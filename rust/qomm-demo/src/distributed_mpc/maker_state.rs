use super::*;

/// Coordinator side of the node-resident Maker state.
///
/// The coordinator never holds a current pool opening.  It only (1) deals the
/// initial opening of a pool it registered itself, (2) tells each node which of
/// the node's own executions canonical DeFMI accepted, and (3) audits that the
/// seven partial commitments still add up to the canonical pool note.
impl DistributedMpcEngine {
    pub(super) fn circuit_input_count(&mut self, policies: &[Policy]) -> Result<u64, String> {
        if let Some(count) = self.input_count_cache {
            return Ok(count);
        }
        let probe = Request {
            asset: 0,
            qty: 1,
            direction: 0,
            entity: 0,
            is_real: 0,
        };
        let settlement = MpcSettlementInputs {
            user_limit: 1,
            taker_securities_reserve: 0,
            taker_cash_reserve: 0,
            maker_securities_reserves: vec![0; self.n_makers],
            maker_cash_reserves: vec![0; self.n_makers],
        };
        let (party_files, _, _, _) = self.generate(RoundInputGeneration {
            policies,
            request: &probe,
            settlement: &settlement,
            now: 1,
            round_slot: 0,
            response_mask: 1,
            fill_mask: 1,
        })?;
        let count = party_files
            .first()
            .map(|input| input.split_whitespace().count())
            .ok_or_else(|| "circuit probe produced no party input".to_string())?;
        let count = u64::try_from(count).map_err(|_| "party input count exceeds u64")?;
        self.input_count_cache = Some(count);
        Ok(count)
    }

    pub(super) fn maker_state_views(&self) -> Result<Vec<MakerStateView>, String> {
        let views = thread::scope(|scope| {
            self.endpoints
                .iter()
                .enumerate()
                .map(|(node, endpoint)| {
                    let timeout = self.timeout;
                    scope.spawn(move || {
                        let value = endpoint.get("/v1/maker-state", timeout)?;
                        serde_json::from_value::<MakerStateView>(value).map_err(|error| {
                            format!("MPC node {node} returned an invalid Maker-state view: {error}")
                        })
                    })
                })
                .collect::<Vec<_>>()
                .into_iter()
                .map(|handle| {
                    handle
                        .join()
                        .map_err(|_| "Maker-state client panicked".to_string())?
                })
                .collect::<Result<Vec<_>, String>>()
        })?;
        for (node, view) in views.iter().enumerate() {
            if view.node != node
                || view.source_sha256 != self.source_sha256
                || view.sharing != MAKER_STATE_SHARING
                || view.n_mm != self.config.n_mm
            {
                return Err(format!(
                    "MPC node {node} reports Maker state for another node, circuit, or sharing"
                ));
            }
        }
        Ok(views)
    }

    pub(super) fn node_round_receipts(&self) -> Result<Vec<Vec<NodeRoundReceiptView>>, String> {
        thread::scope(|scope| {
            self.endpoints
                .iter()
                .enumerate()
                .map(|(node, endpoint)| {
                    let timeout = self.timeout;
                    scope.spawn(move || {
                        let value = endpoint.get("/v1/rounds", timeout)?;
                        let receipts = value
                            .get("receipts")
                            .cloned()
                            .ok_or_else(|| format!("MPC node {node} returned no receipt list"))?;
                        serde_json::from_value::<Vec<NodeRoundReceiptView>>(receipts).map_err(
                            |error| {
                                format!("MPC node {node} returned an invalid receipt list: {error}")
                            },
                        )
                    })
                })
                .collect::<Vec<_>>()
                .into_iter()
                .map(|handle| {
                    handle
                        .join()
                        .map_err(|_| "round-receipt client panicked".to_string())?
                })
                .collect::<Result<Vec<_>, String>>()
        })
    }

    /// The standing pools the current Maker authorities allocate from, in the
    /// circuit's rail order.
    pub(super) fn bound_standing_pools(&self) -> Vec<(usize, u8, CachedMakerPool)> {
        let mut pools = Vec::new();
        for (maker, authority) in self.maker_authorities.iter().enumerate() {
            let Some(authority) = authority else {
                continue;
            };
            for pool in &authority.standing_pools {
                pools.push((maker, standing_rail(pool.mandate.direction), pool.clone()));
            }
        }
        pools
    }

    /// Deal the initial opening of every registered pool to the seven nodes.
    /// Only a node set with no resident state at all may be seeded.
    pub(super) fn seed_maker_state(&self) -> Result<(), String> {
        let mut per_node = vec![Vec::with_capacity(5 * self.config.n_mm); self.n_parties];
        for maker in 0..self.config.n_mm {
            let values: [Scalar; 5] = match self
                .maker_authorities
                .get(maker)
                .and_then(Option::as_ref)
            {
                Some(authority) => [
                    Scalar::from(
                        u64::try_from(authority.inventory_reserve)
                            .map_err(|_| format!("Maker {maker} inventory reserve exceeds u64"))?,
                    ),
                    Scalar::from(authority.inventory_reserve_blinding),
                    Scalar::from(
                        u64::try_from(authority.cash_reserve)
                            .map_err(|_| format!("Maker {maker} cash reserve exceeds u64"))?,
                    ),
                    Scalar::from(authority.cash_reserve_blinding),
                    Scalar::from(self.maker_handle_scalars[maker]),
                ],
                None if maker >= self.n_makers => [Scalar::ZERO; 5],
                None => return Err(format!("Maker {maker} has no preauthorized policy to seed")),
            };
            for value in values {
                for (node, share) in deal_additive_shares(&value, self.n_parties)
                    .into_iter()
                    .enumerate()
                {
                    per_node[node].push(share);
                }
            }
        }
        let bindings = self
            .bound_standing_pools()
            .into_iter()
            .map(|(maker, direction, pool)| StandingPoolBinding {
                maker,
                direction,
                pool_id: pool.pool_id,
                pool_sequence: 0,
            })
            .collect::<Vec<_>>();
        thread::scope(|scope| {
            self.endpoints
                .iter()
                .zip(per_node)
                .enumerate()
                .map(|(node, (endpoint, dvp_input_shares))| {
                    let timeout = self.timeout;
                    let request = MakerStateSeedRequest {
                        version: PROTOCOL_VERSION,
                        node,
                        source_sha256: self.source_sha256.clone(),
                        dvp_input_shares,
                        bindings: bindings.clone(),
                    };
                    scope.spawn(move || {
                        endpoint
                            .post(
                                "/v1/maker-state/seed",
                                &serde_json::to_value(request)
                                    .map_err(|error| error.to_string())?,
                                timeout,
                            )
                            .map(|_| ())
                            .map_err(|error| {
                                format!("MPC node {node} refused its Maker-state seed: {error}")
                            })
                    })
                })
                .collect::<Vec<_>>()
                .into_iter()
                .map(|handle| {
                    handle
                        .join()
                        .map_err(|_| "Maker-state seed client panicked".to_string())?
                })
                .collect::<Result<Vec<_>, String>>()
        })?;
        Ok(())
    }

    /// Seed the nodes if none of them holds a state yet.  Called after the
    /// standing pools exist on canonical DeFMI; partial seeding fails closed.
    /// Every node answers `/health` with the gateway's circuit digest.  The
    /// same test gates the corporate queue: a request is claimed for dispatch
    /// only when this holds, and stays `queued` otherwise.
    pub(super) fn committee_healthy(&self) -> bool {
        let health_timeout = self.timeout.min(Duration::from_secs(2));
        thread::scope(|scope| {
            self.endpoints
                .iter()
                .map(|endpoint| {
                    scope.spawn(|| endpoint.healthy(&self.source_sha256, health_timeout))
                })
                .collect::<Vec<_>>()
                .into_iter()
                .all(|handle| handle.join().unwrap_or(false))
        })
    }

    pub(super) fn ensure_maker_state_seeded(&self) -> Result<bool, String> {
        let views = self.maker_state_views()?;
        let initialized = views.iter().filter(|view| view.initialized).count();
        if initialized == views.len() {
            return Ok(false);
        }
        if initialized != 0 {
            return Err(
                "only part of the MPC node set holds resident Maker state; repair the missing nodes before dispatching RFQs"
                    .into(),
            );
        }
        self.seed_maker_state()?;
        Ok(true)
    }

    /// Find the execution whose remainder became `canonical`'s current pool
    /// note.  The note id commits to the proof job id, and the job id commits
    /// to all seven nodes' input, output, and persistence digests, so a match
    /// identifies the exact persistence files each node must commit from.
    pub(super) fn locate_accepted_execution(
        &self,
        receipts: &[Vec<NodeRoundReceiptView>],
        pool: &CachedMakerPool,
        canonical_note_id: [u8; 32],
        remainder_commitment: [u8; 32],
        input_count: u64,
    ) -> Result<Option<(String, u32, [u8; 32])>, String> {
        let source_digest = decode_hex32(&self.source_sha256, "MPC source digest")?;
        let manifest = qomm_manifest_v1();
        let Some(first) = receipts.first() else {
            return Ok(None);
        };
        for candidate in first {
            let mut nodes = Vec::with_capacity(self.n_parties);
            let mut complete = true;
            for node_receipts in receipts {
                let Some(receipt) = node_receipts.iter().find(|receipt| {
                    receipt.round_id == candidate.round_id
                        && receipt.execution_generation == candidate.execution_generation
                }) else {
                    complete = false;
                    break;
                };
                nodes.push(ExecutionNodeDigest {
                    batch_digest: decode_hex32(&receipt.input_sha256, "MPC input digest")?,
                    source_digest,
                    stdout_digest: decode_hex32(&receipt.stdout_sha256, "MPC stdout digest")?,
                    stderr_digest: decode_hex32(&receipt.stderr_sha256, "MPC stderr digest")?,
                    persistence_digest: decode_hex32(
                        &receipt.persistence_sha256,
                        "MPC persistence digest",
                    )?,
                });
            }
            if !complete || candidate.sequence == 0 {
                continue;
            }
            let plan = ApplicationExecutionPlan::new(
                &manifest,
                ExecutionShape {
                    lane: execution_lane_for_admission(candidate.sequence)?,
                    slot: candidate.slot,
                    generation: u64::from(candidate.execution_generation),
                    frame_count: 1,
                    input_count: if candidate.input_count == 0 {
                        input_count
                    } else {
                        candidate.input_count
                    },
                    order_digest: decode_hex32(&candidate.order_digest, "admission order")?,
                    nodes,
                },
            )
            .map_err(|error| error.to_string())?;
            let job_id = plan.job_id();
            let note = allocation_note(
                pool.mandate.asset_id,
                remainder_commitment,
                pool.pool_id,
                job_id,
                b"remainder",
            )?;
            if note.note_id == canonical_note_id {
                return Ok(Some((
                    candidate.round_id.clone(),
                    candidate.execution_generation,
                    job_id,
                )));
            }
        }
        Ok(None)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn commit_maker_state_on_nodes(
        &self,
        nodes: &[usize],
        expected_generations: &[u64],
        round_id: &str,
        execution_generation: u32,
        maker: usize,
        direction: u8,
        job_id: [u8; 32],
        remainder_note_id: [u8; 32],
        pool_id: [u8; 32],
        pool_sequence: u64,
    ) -> Vec<Result<MakerStateCommitResponse, String>> {
        thread::scope(|scope| {
            nodes
                .iter()
                .map(|node| {
                    let node = *node;
                    let endpoint = &self.endpoints[node];
                    let timeout = self.timeout;
                    let request = MakerStateCommitRequest {
                        version: PROTOCOL_VERSION,
                        node,
                        source_sha256: self.source_sha256.clone(),
                        round_id: round_id.to_string(),
                        execution_generation,
                        maker,
                        direction,
                        expected_generation: expected_generations[node],
                        proof_job_id: hex::encode(job_id),
                        remainder_note_id: hex::encode(remainder_note_id),
                        pool_id: hex::encode(pool_id),
                        pool_sequence,
                    };
                    scope.spawn(move || {
                        let value = endpoint.post(
                            "/v1/maker-state/commit",
                            &serde_json::to_value(request).map_err(|error| error.to_string())?,
                            timeout,
                        )?;
                        let response: MakerStateCommitResponse = serde_json::from_value(value)
                            .map_err(|error| {
                                format!(
                                    "MPC node {node} returned an invalid commit receipt: {error}"
                                )
                            })?;
                        response.receipt.verify()?;
                        if usize::from(response.receipt.node) != node
                            || response.receipt.maker != maker
                            || response.receipt.direction != direction
                            || response.receipt.proof_job_id != job_id
                            || response.receipt.allocation_statement != remainder_note_id
                        {
                            return Err(format!(
                                "MPC node {node} committed another allocation than requested"
                            ));
                        }
                        Ok(response)
                    })
                })
                .collect::<Vec<_>>()
                .into_iter()
                .map(|handle| {
                    handle
                        .join()
                        .map_err(|_| "Maker-state commit client panicked".to_string())?
                })
                .collect()
        })
    }

    pub(super) fn rebind_maker_state_on_nodes(
        &self,
        maker: usize,
        direction: u8,
        pool_id: [u8; 32],
        amount: u64,
        blinding: u64,
        expected_generations: &[u64],
    ) -> Result<(), String> {
        let amount_shares = deal_additive_shares(&Scalar::from(amount), self.n_parties);
        let blinding_shares = deal_additive_shares(&Scalar::from(blinding), self.n_parties);
        thread::scope(|scope| {
            self.endpoints
                .iter()
                .enumerate()
                .map(|(node, endpoint)| {
                    let timeout = self.timeout;
                    let request = MakerStateRebindRequest {
                        version: PROTOCOL_VERSION,
                        node,
                        source_sha256: self.source_sha256.clone(),
                        maker,
                        direction,
                        expected_generation: expected_generations[node],
                        pool_id: hex::encode(pool_id),
                        amount_share: amount_shares[node].clone(),
                        blinding_share: blinding_shares[node].clone(),
                    };
                    scope.spawn(move || {
                        endpoint
                            .post(
                                "/v1/maker-state/rebind",
                                &serde_json::to_value(request)
                                    .map_err(|error| error.to_string())?,
                                timeout,
                            )
                            .map(|_| ())
                            .map_err(|error| {
                                format!("MPC node {node} refused the pool rebind: {error}")
                            })
                    })
                })
                .collect::<Vec<_>>()
                .into_iter()
                .map(|handle| {
                    handle
                        .join()
                        .map_err(|_| "Maker-state rebind client panicked".to_string())?
                })
                .collect::<Result<Vec<_>, String>>()
        })?;
        Ok(())
    }

    /// Bring every node's resident Maker state into agreement with canonical
    /// DeFMI before an RFQ executes, then audit it.
    ///
    /// * A pool the node has never seen, or has seen at an older identity, is
    ///   rebound with a fresh dealing of the registration opening while the
    ///   pool is still at sequence zero.
    /// * A pool DeFMI has allocated from is caught up from the node's own
    ///   persistence of the accepted execution, located through the remainder
    ///   note.  This covers a coordinator crash between DeFMI acceptance and
    ///   the node commit, a coordinator restart, and a node that missed a
    ///   commit while its peers advanced.
    /// * Finally the seven partial commitments must equal the canonical pool
    ///   note commitment for every pool; otherwise no RFQ is dispatched.
    pub(super) fn reconcile_maker_state(&mut self, policies: &[Policy]) -> Result<Value, String> {
        let input_count = self.circuit_input_count(policies)?;
        let market = self.defmi_market.as_ref().ok_or_else(|| {
            "Maker-state reconciliation has no authoritative DeFMI market".to_string()
        })?;
        if self.ensure_maker_state_seeded()? {
            println!(
                "qomm-demo: seeded resident Maker state on all {} MPC nodes",
                self.n_parties
            );
        }
        let mut views = self.maker_state_views()?;
        let mut actions = Vec::new();
        let mut round_receipts: Option<Vec<Vec<NodeRoundReceiptView>>> = None;
        for (maker, direction, pool) in self.bound_standing_pools() {
            let canonical = market.standing_note_pool(pool.pool_id)?;
            let parent_note = market.note_output(canonical.current_pool_note_id)?;
            let pool_hex = hex::encode(pool.pool_id);
            let generations = views.iter().map(|view| view.generation).collect::<Vec<_>>();
            let mut behind = Vec::new();
            for view in &views {
                match view.binding(maker, direction) {
                    Some(binding)
                        if binding.pool_id == pool_hex
                            && binding.pool_sequence == canonical.sequence => {}
                    Some(binding)
                        if binding.pool_id == pool_hex
                            && binding.pool_sequence > canonical.sequence =>
                    {
                        return Err(format!(
                            "MPC node {} is ahead of canonical DeFMI for Maker {maker} pool {}; refusing to execute",
                            view.node, &pool_hex[..16]
                        ));
                    }
                    _ => behind.push(view.node),
                }
            }
            if !behind.is_empty() {
                if canonical.sequence == 0 {
                    // Never allocated from: the registration opening is the
                    // current opening and the coordinator registered it.
                    let authority = self.maker_authorities[maker].as_ref().ok_or_else(|| {
                        format!("Maker {maker} lost its authority during reconciliation")
                    })?;
                    let (amount, blinding) = match direction {
                        0 => (
                            authority.inventory_reserve,
                            authority.inventory_reserve_blinding,
                        ),
                        _ => (authority.cash_reserve, authority.cash_reserve_blinding),
                    };
                    let amount = u64::try_from(amount)
                        .map_err(|_| format!("Maker {maker} reserve is outside u64"))?;
                    self.rebind_maker_state_on_nodes(
                        maker,
                        direction,
                        pool.pool_id,
                        amount,
                        blinding,
                        &generations,
                    )?;
                    actions.push(json!({
                        "action": "rebind",
                        "maker": maker,
                        "direction": direction,
                        "pool_id": pool_hex,
                        "nodes": (0..self.n_parties).collect::<Vec<_>>(),
                    }));
                } else {
                    if round_receipts.is_none() {
                        round_receipts = Some(self.node_round_receipts()?);
                    }
                    let receipts = round_receipts
                        .as_ref()
                        .expect("round receipts were just fetched");
                    let (round_id, execution_generation, job_id) = self
                        .locate_accepted_execution(
                            receipts,
                            &pool,
                            canonical.current_pool_note_id,
                            parent_note.value_commitment,
                            input_count,
                        )?
                        .ok_or_else(|| {
                            format!(
                                "Maker {maker} pool {} is at DeFMI sequence {} but no MPC node set still holds the accepted execution; the pool needs operator re-registration",
                                &pool_hex[..16], canonical.sequence
                            )
                        })?;
                    let results = self.commit_maker_state_on_nodes(
                        &behind,
                        &generations,
                        &round_id,
                        execution_generation,
                        maker,
                        direction,
                        job_id,
                        canonical.current_pool_note_id,
                        pool.pool_id,
                        canonical.sequence,
                    );
                    for (node, result) in behind.iter().zip(&results) {
                        if let Err(error) = result {
                            return Err(format!(
                                "MPC node {node} could not catch up Maker {maker} pool {}: {error}",
                                &pool_hex[..16]
                            ));
                        }
                    }
                    actions.push(json!({
                        "action": "catch_up",
                        "maker": maker,
                        "direction": direction,
                        "pool_id": pool_hex,
                        "pool_sequence": canonical.sequence,
                        "round_id": round_id,
                        "execution_generation": execution_generation,
                        "proof_job_id": hex::encode(job_id),
                        "nodes": behind,
                    }));
                }
                views = self.maker_state_views()?;
            }
            // Audit: the seven shares must still open the canonical pool note.
            let partials = views
                .iter()
                .map(|view| {
                    view.binding(maker, direction)
                        .filter(|binding| {
                            binding.pool_id == pool_hex && binding.pool_sequence == canonical.sequence
                        })
                        .ok_or_else(|| {
                            format!(
                                "MPC node {} still lacks Maker {maker} pool {} after reconciliation",
                                view.node, &pool_hex[..16]
                            )
                        })
                        .and_then(|binding| {
                            decode_hex32(&binding.partial_commitment, "partial commitment")
                        })
                })
                .collect::<Result<Vec<_>, String>>()?;
            let combined = combine_partial_commitments(
                &partials,
                MAKER_STATE_SHARING,
                u16::try_from(self.n_parties).map_err(|_| "party count exceeds u16")?,
            )?;
            if combined != parent_note.value_commitment {
                return Err(format!(
                    "resident MPC Maker state for Maker {maker} pool {} does not open the canonical DeFMI pool note at sequence {}; refusing to execute",
                    &pool_hex[..16], canonical.sequence
                ));
            }
        }
        Ok(json!({
            "sharing": MAKER_STATE_SHARING,
            "generations": views.iter().map(|view| view.generation).collect::<Vec<_>>(),
            "pools": views
                .first()
                .map(|view| view.bindings.len())
                .unwrap_or(0),
            "actions": actions,
        }))
    }
}
