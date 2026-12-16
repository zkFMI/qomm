use super::*;

impl Room {
    pub fn run_round(&mut self) -> Result<RoundResult, String> {
        self.round_number += 1;
        self.now += 1;
        let started = Instant::now();
        let request = self.request.clone();
        let (policies, reserve_reasons) = self.effective_policies(&request);
        let padded = self.padded();
        let reference = self
            .assets
            .iter()
            .map(|asset| asset.reference)
            .collect::<Vec<_>>();
        let settlement_inputs = self
            .engine
            .is_some()
            .then(|| self.mpc_settlement_inputs(&request))
            .transpose()?;
        let mut result = if let Some(engine) = self.engine.as_mut() {
            let robust = engine.robust();
            let corrupt = self
                .behaviours
                .iter()
                .filter_map(|(node, behaviour)| (behaviour == LIE_PRODUCT).then_some(*node))
                .collect::<Vec<_>>();
            let inert = self
                .behaviours
                .iter()
                .filter_map(|(node, behaviour)| {
                    (behaviour != HONEST && !(robust && behaviour == LIE_PRODUCT)).then_some(*node)
                })
                .collect::<Vec<_>>();
            match engine.quote(
                &policies,
                &request,
                settlement_inputs
                    .as_ref()
                    .expect("external MPC has settlement inputs"),
                self.now,
                &corrupt,
            ) {
                Ok(round) => {
                    let mut stats = round.stats;
                    if !inert.is_empty() {
                        stats["inert_behaviours"] = json!(inert);
                    }
                    let aborted = !round.verified;
                    let corrections = round.named.len();
                    RoundResult {
                        number: self.round_number,
                        engine: "mpc".into(),
                        request,
                        outcome: round.outcome,
                        filled: round.filled,
                        masked_key: round.masked_key,
                        mask: round.mask,
                        padded,
                        named: round.named,
                        rejected: Vec::new(),
                        reductions: 0,
                        corrections,
                        aborted,
                        abort_reason: if aborted {
                            round.detail.clone()
                        } else {
                            String::new()
                        },
                        abort_code: if aborted {
                            "mismatch".into()
                        } else {
                            String::new()
                        },
                        abort_fields: BTreeMap::new(),
                        product_capacity: qomm_audit::locate::capacity(
                            self.n_nodes,
                            2 * self.threshold,
                        ),
                        open_capacity: qomm_audit::locate::capacity(self.n_nodes, self.threshold),
                        silent: Vec::new(),
                        corrupted_inputs: Vec::new(),
                        input_check: self.input_check,
                        elapsed_ms: started.elapsed().as_secs_f64() * 1_000.0,
                        settled: false,
                        node_shares: round.node_shares,
                        used_policies: policies,
                        verified: Some(round.verified),
                        verified_detail: round.detail,
                        engine_stats: stats,
                        product_handoff: round.product_handoff,
                    }
                }
                Err(error) => RoundResult {
                    number: self.round_number,
                    engine: "mpc".into(),
                    request,
                    outcome: crate::model::Outcome::default(),
                    filled: false,
                    masked_key: i128::from(self.rng.gen::<u32>()),
                    mask: self.rng.gen::<u32>() as u64,
                    padded,
                    named: BTreeMap::new(),
                    rejected: Vec::new(),
                    reductions: 0,
                    corrections: 0,
                    aborted: true,
                    abort_reason: error.clone(),
                    abort_code: if is_corporate_queue_pending(&error) {
                        "queued".into()
                    } else {
                        "engine".into()
                    },
                    abort_fields: BTreeMap::new(),
                    product_capacity: 0,
                    open_capacity: 0,
                    silent: Vec::new(),
                    corrupted_inputs: Vec::new(),
                    input_check: self.input_check,
                    elapsed_ms: started.elapsed().as_secs_f64() * 1_000.0,
                    settled: false,
                    node_shares: BTreeMap::new(),
                    used_policies: policies,
                    verified: Some(false),
                    verified_detail: error.clone(),
                    engine_stats: json!({"error": error}),
                    product_handoff: None,
                },
            }
        } else {
            let session = Session::new(
                self.n_nodes,
                self.threshold,
                self.behaviours.clone(),
                self.rng.gen(),
            )?;
            let protocol =
                session.run(&policies, &request, &reference, self.now, self.input_check)?;
            let mask = self.rng.gen::<u32>() as u64;
            let masked_key = if let (Some(cost), Some(winner)) =
                (protocol.outcome.cost, protocol.outcome.winner)
            {
                if protocol.transcript.aborted {
                    i128::from(self.rng.gen::<u32>())
                } else {
                    i128::from(cost) * padded as i128 + winner as i128 + i128::from(mask)
                }
            } else {
                i128::from(self.rng.gen::<u32>())
            };
            let filled = !protocol.transcript.aborted
                && request.is_real != 0
                && match (request.direction, protocol.outcome.price) {
                    (BUY, Some(price)) => price <= self.request_limit,
                    (SELL, Some(price)) => price >= self.request_limit,
                    _ => false,
                };
            RoundResult {
                number: self.round_number,
                engine: "sim".into(),
                request,
                outcome: protocol.outcome,
                filled,
                masked_key,
                mask,
                padded,
                named: protocol.transcript.named,
                rejected: protocol.transcript.rejected,
                reductions: protocol.transcript.reductions,
                corrections: protocol.transcript.corrections,
                aborted: protocol.transcript.aborted,
                abort_reason: protocol.transcript.abort_reason,
                abort_code: protocol.transcript.abort_code,
                abort_fields: protocol.transcript.abort_fields,
                product_capacity: protocol.transcript.product_capacity,
                open_capacity: protocol.transcript.open_capacity,
                silent: protocol.transcript.silent,
                corrupted_inputs: protocol.transcript.corrupted_inputs,
                input_check: self.input_check,
                elapsed_ms: started.elapsed().as_secs_f64() * 1_000.0,
                settled: false,
                node_shares: protocol.node_shares,
                used_policies: protocol.used_policies,
                verified: None,
                verified_detail: String::new(),
                engine_stats: json!({}),
                product_handoff: None,
            }
        };
        for quote in &mut result.outcome.quotes {
            if let Some(reason) = reserve_reasons.get(&quote.maker) {
                quote.reason.clone_from(reason);
            }
        }
        self.last = Some(result.clone());
        self.history.push(result.clone());
        if self.history.len() > 20 {
            self.history.drain(..self.history.len() - 20);
        }
        if result.aborted && result.abort_code == "queued" {
            // The public view intentionally reduces every post-reserve failure
            // to one reconciliation state.  Preserve the internal cause at the
            // coordinator boundary so operators can distinguish a node outage
            // from a proof, policy, or DeFMI consistency failure without
            // logging the plaintext RFQ.
            eprintln!(
                "qomm-demo round {} awaiting reconciliation: {}",
                result.number, result.abort_reason
            );
            self.note_all("reserve_queued", "warn", json!({"number": result.number}));
        } else if result.aborted {
            self.note_all(
                "stopped",
                "bad",
                json!({
                    "number": result.number,
                    "why": result.abort_code,
                    "detail": result.abort_reason,
                    "fields": result.abort_fields,
                }),
            );
        } else if result.corrections > 0 {
            self.note_all(
                "corrected",
                "warn",
                json!({
                    "number": result.number,
                    "corrections": result.corrections,
                    "reductions": result.reductions,
                    "named": result.named.keys().copied().collect::<Vec<_>>(),
                }),
            );
        } else {
            self.note_all(
                "finished",
                "info",
                json!({"number": result.number, "real": result.request.is_real != 0}),
            );
        }
        if !result.rejected.is_empty() {
            self.note_all(
                "refused",
                "bad",
                json!({
                    "who": result.rejected.iter().map(|row| row.0).collect::<Vec<_>>()
                }),
            );
        } else if !result.corrupted_inputs.is_empty() && !result.input_check {
            self.note_all("unchecked", "bad", json!({"who": result.corrupted_inputs}));
        }
        Ok(result)
    }

    /// A Taker reserve kept for a replay that will never come: the round
    /// ended awaiting canonical reconciliation, but the corporate request has
    /// since been finalized on canonical state without a replay (the
    /// participant module released it after the gateway's no-fill refund lost
    /// a race to its own).  Nothing in the queue can be claimed, so the local
    /// projection is released here and the round recorded as released; the
    /// next signed request is admitted again.  A `consumed` entry the room
    /// never settled is left alone and reported, since the fill it would
    /// need is not known here.
    pub(super) fn drop_finalized_taker_reservation(&mut self) -> Result<bool, String> {
        if self.taker_reservation.is_none() {
            return Ok(false);
        }
        let finalized = match self.engine.as_mut() {
            Some(engine) => engine.retained_corporate_finalized()?,
            None => None,
        };
        let Some(status) = finalized else {
            return Ok(false);
        };
        if status != "released" {
            eprintln!(
                "qomm-demo: the retained corporate request is `{status}` on canonical state but the room never settled it; the Taker reserve is kept for the operator"
            );
            return Ok(false);
        }
        let Some(reservation) = self.release_taker_reservation()? else {
            return Ok(false);
        };
        self.record_settlement(
            reservation.round,
            "released",
            "corporate_finalized",
            "the corporate outbox entry was released on canonical state without a replay; the retained Taker reserve is dropped",
            None,
            reservation.asset,
            reservation.direction,
            reservation.quantity,
            None,
            None,
            reservation.limit_price,
        );
        eprintln!(
            "qomm-demo round {} released on canonical state; the retained Taker reserve is dropped",
            reservation.round
        );
        Ok(true)
    }

    /// Let the distributed engine replay one participant-owned corporate
    /// request without requiring another browser click. The replayed request
    /// carries its original policy/request/reserve snapshot; current screen
    /// controls are never substituted into an older queued RFQ.
    pub fn drain_mpc_queue(&mut self) -> Result<bool, String> {
        if self.busy {
            return Ok(false);
        }
        let started = Instant::now();
        let queued = match self.engine.as_mut() {
            Some(engine) => engine.replay_queued()?,
            None => None,
        };
        let Some(queued) = queued else {
            return self.drop_finalized_taker_reservation();
        };
        let asset = usize::try_from(queued.request.asset)
            .ok()
            .filter(|asset| *asset < self.assets.len())
            .ok_or_else(|| "queued request names an unknown asset".to_string())?;
        let (rail, amount) = if queued.request.direction == BUY {
            let expected = queued
                .request
                .qty
                .checked_mul(queued.settlement.user_limit)
                .ok_or_else(|| "queued Taker cash reserve overflowed".to_string())?;
            if queued.settlement.taker_cash_reserve != expected
                || queued.settlement.taker_securities_reserve != 0
            {
                return Err("queued buy differs from its signed cash reserve".into());
            }
            ("cash".to_string(), expected)
        } else if queued.request.direction == SELL {
            if queued.settlement.taker_securities_reserve != queued.request.qty
                || queued.settlement.taker_cash_reserve != 0
            {
                return Err("queued sell differs from its signed inventory reserve".into());
            }
            ("inventory".to_string(), queued.request.qty)
        } else {
            return Err("queued request direction is outside buy or sell".into());
        };
        if amount <= 0 || queued.settlement.user_limit <= 0 {
            return Err("queued request has no valid Taker reserve".into());
        }
        let result_number = if let Some(reservation) = self.taker_reservation.as_ref() {
            if reservation.asset != asset
                || reservation.direction != queued.request.direction
                || reservation.quantity != queued.request.qty
                || reservation.limit_price != queued.settlement.user_limit
                || reservation.amount != amount
                || reservation.rail != rail
            {
                return Err("queued request differs from the retained Taker reserve".into());
            }
            reservation.round
        } else {
            // The corporate queue and DeFMI reserve survive a gateway restart,
            // while this explanatory portfolio does not. Restore only the
            // matching local projection from the queued signed envelope.
            let round = self
                .round_number
                .checked_add(1)
                .ok_or_else(|| "round number overflowed while replaying the queue".to_string())?;
            if rail == "cash" {
                if self.taker_portfolio.cash_available < amount {
                    return Err(
                        "local Taker projection cannot restore the queued cash reserve".into(),
                    );
                }
                self.taker_portfolio.cash_available -= amount;
                self.taker_portfolio.cash_reserved += amount;
            } else {
                if self.taker_portfolio.inventory_available[asset] < amount {
                    return Err(
                        "local Taker projection cannot restore the queued inventory reserve".into(),
                    );
                }
                self.taker_portfolio.inventory_available[asset] -= amount;
                self.taker_portfolio.inventory_reserved[asset] += amount;
            }
            self.taker_portfolio.validate()?;
            self.taker_reservation = Some(TakerReservation {
                round,
                asset,
                direction: queued.request.direction,
                quantity: queued.request.qty,
                limit_price: queued.settlement.user_limit,
                amount,
                rail,
            });
            round
        };
        self.round_number = self.round_number.max(result_number);
        self.now = self.now.max(queued.market_time);
        let mut round = queued.round;
        let aborted = !round.verified;
        let abort_code = if aborted && is_corporate_queue_pending(&round.detail) {
            "queued"
        } else if aborted {
            "mismatch"
        } else {
            ""
        };
        let corrections = round.named.len();
        round.stats["corporate_queue_replay"] = json!({
            "automatic": true,
            "original_market_time": queued.market_time,
            "current_controls_substituted": false,
            "settlement_input": {
                "user_limit": queued.settlement.user_limit,
                "taker_securities_reserve": queued.settlement.taker_securities_reserve,
                "taker_cash_reserve": queued.settlement.taker_cash_reserve,
            },
        });
        let result = RoundResult {
            number: result_number,
            engine: "mpc".into(),
            request: queued.request,
            outcome: round.outcome,
            filled: round.filled,
            masked_key: round.masked_key,
            mask: round.mask,
            padded: self.padded(),
            named: round.named,
            rejected: Vec::new(),
            reductions: 0,
            corrections,
            aborted,
            abort_reason: if aborted {
                round.detail.clone()
            } else {
                String::new()
            },
            abort_code: abort_code.into(),
            abort_fields: BTreeMap::new(),
            product_capacity: qomm_audit::locate::capacity(self.n_nodes, 2 * self.threshold),
            open_capacity: qomm_audit::locate::capacity(self.n_nodes, self.threshold),
            silent: Vec::new(),
            corrupted_inputs: Vec::new(),
            input_check: self.input_check,
            elapsed_ms: started.elapsed().as_secs_f64() * 1_000.0,
            settled: false,
            node_shares: round.node_shares,
            used_policies: queued.policies,
            verified: Some(round.verified),
            verified_detail: round.detail,
            engine_stats: round.stats,
            product_handoff: round.product_handoff,
        };
        self.last = Some(result.clone());
        if let Some(existing) = self
            .history
            .iter_mut()
            .find(|existing| existing.number == result.number)
        {
            *existing = result.clone();
        } else {
            self.history.push(result.clone());
        }
        if self.history.len() > 20 {
            self.history.drain(..self.history.len() - 20);
        }
        if result.aborted {
            eprintln!(
                "qomm-demo replay round {} awaiting reconciliation: {}",
                result.number, result.abort_reason
            );
            self.note_all(
                "stopped",
                "bad",
                json!({
                    "number": result.number,
                    "detail": result.abort_reason,
                    "corporate_queue_replay": true,
                }),
            );
        } else {
            self.note_all(
                "finished",
                "info",
                json!({
                    "number": result.number,
                    "real": true,
                    "corporate_queue_replay": true,
                }),
            );
        }
        self.settle_last()?;
        self.end_round();
        Ok(true)
    }

    pub(super) fn mpc_settlement_inputs(
        &self,
        request: &Request,
    ) -> Result<MpcSettlementInputs, String> {
        let mut taker_securities_reserve = 0;
        let mut taker_cash_reserve = 0;
        if request.is_real != 0 {
            let reserve = self
                .taker_reservation
                .as_ref()
                .ok_or_else(|| "real MPC request has no signed Taker reserve".to_string())?;
            if reserve.direction == BUY {
                taker_cash_reserve = reserve.amount;
            } else {
                taker_securities_reserve = reserve.amount;
            }
        }
        let settlement = MpcSettlementInputs {
            user_limit: self.request_limit,
            taker_securities_reserve,
            taker_cash_reserve,
            maker_securities_reserves: self
                .maker_reserves
                .iter()
                .map(|reserve| reserve.standing_inventory)
                .collect(),
            maker_cash_reserves: self
                .maker_reserves
                .iter()
                .map(|reserve| reserve.standing_cash)
                .collect(),
        };
        settlement.validate(self.n_makers)?;
        Ok(settlement)
    }

    pub fn note(&mut self, seat: &str, code: &str, tone: &str, fields: Value) {
        let line = Notice {
            at: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs_f64(),
            code: code.into(),
            fields: fields.as_object().cloned().unwrap_or_default(),
            tone: tone.into(),
        };
        let notices = self.notices.entry(seat.into()).or_default();
        notices.push(line);
        if notices.len() > 40 {
            notices.drain(..notices.len() - 40);
        }
    }

    pub fn note_all(&mut self, code: &str, tone: &str, fields: Value) {
        let seats = self
            .seats
            .keys()
            .cloned()
            .chain(std::iter::once(OBSERVER.into()))
            .collect::<Vec<_>>();
        for seat in seats {
            self.note(&seat, code, tone, fields.clone());
        }
    }

    /// Move only the seats that are not currently held by a person.
    pub fn step_bots(&mut self) -> Result<(), String> {
        let previous_policies = self.policies.clone();
        let previous_portfolios = self.maker_portfolios.clone();
        let previous_reserves = self.maker_reserves.clone();
        for maker in 0..self.n_makers {
            if self.seats[&format!("maker:{maker}")].mode() == "auto" {
                let previous = self.policies[maker].clone();
                step_maker(&mut self.policies[maker], self.assets.len(), &mut self.rng);
                // A Maker policy is compiled and registered for one instrument.
                // Automatic quote refreshes may move prices and inventory state,
                // but must not silently switch the circuit's bound instrument.
                self.policies[maker].asset = previous.asset;
                if self.refresh_maker_reserve(maker).is_err() {
                    self.policies[maker] = previous;
                }
            }
        }
        if self.seats[TAKER].mode() == "auto" {
            step_taker(&mut self.request, self.assets.len(), 0.35, &mut self.rng);
            self.request_limit = self.default_limit(
                usize::try_from(self.request.asset).expect("bot emits a valid asset"),
                self.request.direction,
            );
        }
        let settlement = self.maker_preauthorization_inputs()?;
        if let Some(engine) = self.engine.as_mut() {
            if let Err(error) =
                engine.preauthorize_maker_policies(&self.policies, &settlement, self.now)
            {
                self.policies = previous_policies;
                self.maker_portfolios = previous_portfolios;
                self.maker_reserves = previous_reserves;
                return Err(format!(
                    "scheduled Maker policy refresh failed before the fixed slot: {error}"
                ));
            }
        }
        Ok(())
    }

    /// A cover round computes identically but has no settlement side effect.
    pub fn settle_last(&mut self) -> Result<(), String> {
        let result = self
            .last
            .as_ref()
            .ok_or_else(|| "no completed round to settle".to_string())?
            .clone();
        let asset = usize::try_from(result.request.asset)
            .ok()
            .filter(|asset| *asset < self.assets.len())
            .ok_or_else(|| "completed request names an unknown asset".to_string())?;
        if result.request.is_real == 0 {
            self.record_settlement(
                result.number,
                "cover",
                "cover",
                "",
                None,
                asset,
                result.request.direction,
                result.request.qty,
                None,
                None,
                self.request_limit,
            );
            return Ok(());
        }
        let reservation = self
            .taker_reservation
            .as_ref()
            .ok_or_else(|| "a real request reached settlement without a Taker reserve".to_string())?
            .clone();
        if reservation.round != result.number
            || reservation.asset != asset
            || reservation.direction != result.request.direction
            || reservation.quantity != result.request.qty
        {
            return Err("Taker reservation does not bind the completed request".into());
        }
        if result.aborted && result.abort_code == "queued" {
            self.record_settlement(
                result.number,
                "queued",
                "mpc_queued",
                &result.abort_reason,
                None,
                asset,
                result.request.direction,
                result.request.qty,
                None,
                None,
                reservation.limit_price,
            );
            return Ok(());
        }
        if result.aborted
            || !result.filled
            || result.outcome.winner.is_none()
            || result.outcome.price.is_none()
        {
            self.release_taker_reservation()?;
            let (reason_code, detail) = if result.aborted {
                ("mpc_aborted", result.abort_reason.as_str())
            } else if result.outcome.winner.is_some() && result.outcome.price.is_some() {
                ("price_limit", "")
            } else {
                ("no_maker", "")
            };
            self.record_settlement(
                result.number,
                "released",
                reason_code,
                detail,
                None,
                asset,
                result.request.direction,
                result.request.qty,
                None,
                None,
                reservation.limit_price,
            );
            self.note(
                TAKER,
                "reserve_released",
                "warn",
                json!({"number": result.number, "reason": reason_code}),
            );
            return Ok(());
        }
        let maker = result.outcome.winner.expect("checked winner");
        let price = result.outcome.price.expect("checked price");
        let within_limit = if result.request.direction == BUY {
            price <= reservation.limit_price
        } else {
            price >= reservation.limit_price
        };
        if !within_limit {
            self.release_taker_reservation()?;
            self.record_settlement(
                result.number,
                "released",
                "price_limit",
                "",
                Some(maker),
                asset,
                result.request.direction,
                result.request.qty,
                Some(price),
                None,
                reservation.limit_price,
            );
            self.note(
                TAKER,
                "limit_released",
                "warn",
                json!({"number": result.number}),
            );
            return Ok(());
        }
        let cash = result
            .request
            .qty
            .checked_mul(price)
            .ok_or_else(|| "settlement cash amount overflowed".to_string())?;
        if cash < 0 {
            return Err("settlement price cannot produce negative cash".into());
        }

        let mut maker_portfolio = self.maker_portfolios[maker].clone();
        let mut maker_reserve = self.maker_reserves[maker].clone();
        let mut taker_portfolio = self.taker_portfolio.clone();
        if result.request.direction == BUY {
            if reservation.rail != "cash"
                || reservation.amount < cash
                || taker_portfolio.cash_reserved < reservation.amount
                || maker_reserve.asset != asset
                || maker_reserve.inventory < result.request.qty
                || maker_portfolio.inventory_reserved[asset] < result.request.qty
            {
                return Err("pre-trade reserves do not cover the matched buy".into());
            }
            taker_portfolio.cash_reserved -= reservation.amount;
            taker_portfolio.cash_available = taker_portfolio
                .cash_available
                .checked_add(reservation.amount - cash)
                .ok_or_else(|| "Taker cash refund overflowed".to_string())?;
            taker_portfolio.inventory_available[asset] = taker_portfolio.inventory_available[asset]
                .checked_add(result.request.qty)
                .ok_or_else(|| "Taker received inventory overflowed".to_string())?;
            maker_reserve.inventory -= result.request.qty;
            maker_portfolio.inventory_reserved[asset] -= result.request.qty;
            maker_portfolio.cash_available = maker_portfolio
                .cash_available
                .checked_add(cash)
                .ok_or_else(|| "Maker received cash overflowed".to_string())?;
        } else {
            if reservation.rail != "inventory"
                || taker_portfolio.inventory_reserved[asset] < reservation.amount
                || maker_reserve.asset != asset
                || maker_reserve.cash < cash
                || maker_portfolio.cash_reserved < cash
            {
                return Err("pre-trade reserves do not cover the matched sell".into());
            }
            taker_portfolio.inventory_reserved[asset] -= reservation.amount;
            maker_reserve.cash -= cash;
            maker_portfolio.cash_reserved -= cash;
            maker_portfolio.inventory_available[asset] = maker_portfolio.inventory_available[asset]
                .checked_add(result.request.qty)
                .ok_or_else(|| "Maker received inventory overflowed".to_string())?;
            taker_portfolio.cash_available = taker_portfolio
                .cash_available
                .checked_add(cash)
                .ok_or_else(|| "Taker received cash overflowed".to_string())?;
        }
        maker_portfolio.validate()?;
        taker_portfolio.validate()?;
        self.maker_portfolios[maker] = maker_portfolio;
        self.maker_reserves[maker] = maker_reserve;
        self.taker_portfolio = taker_portfolio;
        self.taker_reservation = None;
        maker_filled(&mut self.policies[maker], &result.request);
        if let Some(last) = self.last.as_mut() {
            last.settled = true;
        }
        if let Some(history) = self
            .history
            .iter_mut()
            .rev()
            .find(|row| row.number == result.number)
        {
            history.settled = true;
        }
        self.record_settlement(
            result.number,
            "settled",
            "automatic_dvp",
            "",
            Some(maker),
            asset,
            result.request.direction,
            result.request.qty,
            Some(price),
            Some(cash),
            reservation.limit_price,
        );
        self.note(
            &format!("maker:{maker}"),
            "you_won",
            "good",
            json!({"number": result.number, "settled": true}),
        );
        self.note(TAKER, "settled", "good", json!({"number": result.number}));
        Ok(())
    }
}
