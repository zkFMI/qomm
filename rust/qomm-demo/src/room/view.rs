use super::*;

impl Room {
    /// The steps a computed round went through, each with what happened.
    ///
    /// The whole round is arithmetic that takes milliseconds; the phases are
    /// how the room shows it afterwards, one broadcast per step, so that a
    /// person can watch where the order is.  The captions are built from the
    /// transcript, so an aborted round stops at the step that stopped it.
    pub fn phases_of(&self, result: &RoundResult) -> Vec<Phase> {
        let n_values = 5 + self.n_makers * FIELDS.len();
        let mut steps = vec![Phase::new(
            "deal",
            format!(
                "{n_values} values split into {} shares each, one share per node",
                self.n_nodes
            ),
            json!({"values": n_values, "nodes": self.n_nodes}),
        )];
        let abort = json!({
            "aborted": true,
            "why": result.abort_code,
            "detail": result.abort_reason,
            "fields": result.abort_fields,
        });
        if result.aborted && result.abort_code == "absent" {
            steps.push(Phase::new("check", result.abort_reason.clone(), abort));
            return steps;
        }
        if result.input_check {
            let rejected = result
                .rejected
                .iter()
                .map(|(node, _, _)| *node)
                .collect::<Vec<_>>();
            if rejected.is_empty() {
                steps.push(Phase::new(
                    "check",
                    format!(
                        "{n_values} x {} shares against the commitments they were dealt under",
                        self.n_nodes
                    ),
                    json!({"values": n_values, "nodes": self.n_nodes, "skipped": false,
                           "rejected": []}),
                ));
            } else {
                let mut fields = abort.clone();
                fields["rejected"] = json!(rejected);
                fields["skipped"] = json!(false);
                steps.push(Phase::new("check", result.abort_reason.clone(), fields));
            }
        } else {
            steps.push(Phase::new(
                "check",
                "skipped: nothing binds a node to the share it was dealt",
                json!({"skipped": true, "rejected": []}),
            ));
        }
        if result.aborted && !result.rejected.is_empty() {
            return steps;
        }
        let degree = 2 * self.threshold;
        let named = result.named.keys().copied().collect::<Vec<_>>();
        // Two products per policy is what the share layer multiplies; the
        // transcript's `reductions` also counts the final opening, so the
        // caption names the products and the field keeps the raw count.
        let products = 2 * result.used_policies.len();
        let mut fields = json!({
            "products": products,
            "reductions": result.reductions,
            "degree": degree,
            "corrections": result.corrections,
            "named": named,
            "aborted": result.aborted,
            "engine": result.engine,
            "engine_stats": result.engine_stats,
        });
        let mut note = if result.engine == "mpc" {
            format!(
                "MP-SPDZ ran the circuit: {} rounds, {} MB",
                result.engine_stats.get("rounds").unwrap_or(&Value::Null),
                result.engine_stats.get("mb").unwrap_or(&Value::Null)
            )
        } else {
            format!("{products} products opened at degree {degree} and decoded")
        };
        if result.corrections > 0 {
            note.push_str(&format!(
                "; corrected {}, named {}",
                result.corrections,
                named
                    .iter()
                    .map(|node| format!("node {node}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        } else if result.aborted {
            note.clone_from(&result.abort_reason);
            fields["why"] = json!(result.abort_code);
            fields["detail"] = json!(result.abort_reason);
            fields["fields"] = json!(result.abort_fields);
        }
        steps.push(Phase::new("reduce", note, fields));
        if !result.aborted {
            steps.push(Phase::new(
                "open",
                "the key opens under the taker's mask; only the taker can subtract it",
                json!({"masked_key": result.masked_key.to_string()}),
            ));
        }
        steps
    }

    pub fn set_phase(&mut self, phase: &Phase) {
        self.phase.clone_from(&phase.name);
        self.phase_note.clone_from(&phase.note);
        self.phase_fields.clone_from(&phase.fields);
    }

    fn settle_phase(&self) -> Phase {
        let number = self.last.as_ref().map(|result| result.number).unwrap_or(0);
        match self
            .settlements
            .iter()
            .rev()
            .find(|settlement| settlement.round == number)
        {
            Some(settlement) => Phase::new(
                "settle",
                format!("{}: {}", settlement.status, settlement.reason_code),
                json!({
                    "status": settlement.status,
                    "reason": settlement.reason_code,
                    "state_root": settlement.state_root,
                    "automatic": settlement.automatic,
                }),
            ),
            None => Phase::new("settle", "no settlement record", json!({})),
        }
    }

    /// Compute a round and stand at its first phase.
    ///
    /// Moves the unattended seats, takes the taker's pre-trade reserve, runs
    /// the protocol, and returns every phase the round went through.  The
    /// room is `busy` from here until [`Room::end_round`]; the server walks
    /// the returned phases with [`Room::set_phase`], broadcasting each.
    pub fn begin_round(&mut self) -> Result<Vec<Phase>, String> {
        if self.busy {
            return Err("a round is already in progress".into());
        }
        self.progress.start(self.n_nodes);
        self.active_taker_session = self.seats.get(TAKER).and_then(|seat| seat.holder.clone());
        if let Err(error) = self.step_bots() {
            self.progress.finish(false);
            return Err(error);
        }
        self.progress.stage("reserve");
        if let Err(error) = self.prepare_taker_reservation() {
            self.progress.finish(false);
            return Err(error);
        }
        self.progress.stage("admission");
        let result = match self.run_round() {
            Ok(result) => result,
            Err(error) => {
                let _ = self.release_taker_reservation();
                self.progress.finish(false);
                return Err(error);
            }
        };
        self.progress.stage("display");
        let phases = self.phases_of(&result);
        self.busy = true;
        if let Some(first) = phases.first() {
            self.set_phase(first);
        }
        Ok(phases)
    }

    /// Settle the computed round and stand at the `settle` phase.
    pub fn finish_round(&mut self) -> Result<(), String> {
        self.progress.stage("reconcile");
        let settled = self.settle_last();
        match &settled {
            Ok(()) => {
                let phase = self.settle_phase();
                self.set_phase(&phase);
            }
            Err(error) => {
                self.progress.finish(false);
                self.set_phase(&Phase::new("done", error.clone(), json!({"error": error})));
                self.busy = false;
            }
        }
        settled
    }

    /// Leave the round: phase `done`, the room free for the next one.
    pub fn end_round(&mut self) {
        self.progress.finish(true);
        let (number, ms) = self
            .last
            .as_ref()
            .map(|result| (result.number, (result.elapsed_ms * 10.0).round() / 10.0))
            .unwrap_or((0, 0.0));
        self.set_phase(&Phase::new(
            "done",
            format!("round {number}"),
            json!({"number": number, "ms": ms}),
        ));
        self.busy = false;
        // A queued/unresolved transaction still owns its seat. Completion
        // releases only the original holder, never a replacement participant.
        if self.taker_reservation.is_none() {
            if let Some(session) = self.active_taker_session.take() {
                self.completed_takers
                    .insert(session.clone(), self.taker_view(self.last.as_ref()));
                if self
                    .seats
                    .get(TAKER)
                    .and_then(|seat| seat.holder.as_deref())
                    == Some(session.as_str())
                {
                    self.release(&session);
                }
            }
        }
    }

    /// One whole round with no pause between its phases.
    pub fn play_round(&mut self) -> Result<RoundResult, String> {
        self.begin_round()?;
        self.finish_round()?;
        self.end_round();
        self.last
            .clone()
            .ok_or_else(|| "round completed without a result".to_string())
    }

    pub fn view(&self, session: &str, config: &DemoConfig, next_round_in: f64) -> Value {
        let seat_id = self.sessions.get(session).cloned();
        let watching = seat_id.as_deref() == Some(OBSERVER);
        let seat = self.seat_of(session);
        let result = self.last.as_ref();
        let (engine, engine_note, robust, robust_reason) = self.engine_description();
        let mut payload = Map::from_iter([
            ("type".into(), json!("view")),
            ("session".into(), json!(session)),
            ("seat".into(), json!(seat_id)),
            (
                "kind".into(),
                json!(seat
                    .map(|seat| seat.kind.as_str())
                    .or(watching.then_some(OBSERVER))),
            ),
            ("index".into(), json!(seat.map(|seat| seat.index))),
            (
                "label".into(),
                json!(seat.map(|seat| seat.label.as_str()).unwrap_or("")),
            ),
            (
                "config".into(),
                json!({
                    "n_makers": self.n_makers,
                    "n_nodes": self.n_nodes,
                    "threshold": self.threshold,
                    "input_check": self.input_check,
                    "round_seconds": config.round_seconds,
                    "step_ms": config.step_ms,
                    "auto_rounds": config.auto_rounds,
                    "engine": engine,
                    "engine_note": engine_note,
                    "assurance": self.engine.as_ref().map(|engine|engine.assurance()),
                    "robust": robust,
                    "robust_reason": robust_reason,
                }),
            ),
            (
                "assets".into(),
                json!(self
                    .assets
                    .iter()
                    .map(|asset| json!({
                        "name": asset.name,
                        "reference": asset.reference,
                        "scale": asset.scale,
                    }))
                    .collect::<Vec<_>>()),
            ),
            ("phase".into(), json!(self.phase)),
            ("phase_note".into(), json!(self.phase_note)),
            ("phase_fields".into(), json!(self.phase_fields)),
            ("busy".into(), json!(self.busy)),
            (
                "next_round_in".into(),
                if self.seats[TAKER].mode() == "manual" {
                    Value::Null
                } else {
                    json!(next_round_in.max(0.0))
                },
            ),
            ("public".into(), self.public_view(result)),
            ("infrastructure".into(), self.infrastructure.clone()),
            (
                "history".into(),
                json!(self
                    .history
                    .iter()
                    .skip(self.history.len().saturating_sub(8))
                    .map(|result| self.public_view(Some(result)))
                    .collect::<Vec<_>>()),
            ),
            ("seats".into(), self.seats_view(session, watching)),
            (
                "notices".into(),
                json!(self
                    .notices
                    .get(seat_id.as_deref().unwrap_or(OBSERVER))
                    .map(|rows| rows
                        .iter()
                        .skip(rows.len().saturating_sub(12))
                        .cloned()
                        .collect::<Vec<_>>())
                    .unwrap_or_default()),
            ),
        ]);
        if seat.is_some_and(|seat| seat.kind == TAKER) {
            payload.insert("taker".into(), self.taker_view(result));
        }
        if let Some(seat) = seat.filter(|seat| seat.kind == MAKER) {
            payload.insert("maker".into(), self.maker_view(seat.index, result));
        }
        if let Some(seat) = seat.filter(|seat| seat.kind == NODE) {
            payload.insert("node".into(), self.node_view(seat.index, result));
        }
        if watching {
            payload.insert("observer".into(), self.observer_view(result));
        }
        payload.insert("progress".into(), self.progress.snapshot());
        if let Some(completed) = self.completed_takers.get(session) {
            payload.insert("completed_taker".into(), completed.clone());
        }
        Value::Object(payload)
    }

    fn public_view(&self, result: Option<&RoundResult>) -> Value {
        let Some(result) = result else {
            return json!({});
        };
        let settlement = self
            .settlements
            .iter()
            .rev()
            .find(|settlement| settlement.round == result.number);
        json!({
            "number": result.number,
            "engine": result.engine,
            "masked_key": result.masked_key.to_string(),
            "reductions": result.reductions,
            "corrections": result.corrections,
            "named": result.named.keys().copied().collect::<Vec<_>>(),
            "named_counts": result.named.iter().map(|(node,count)| (node.to_string(),json!(count))).collect::<Map<_,_>>(),
            "aborted": result.aborted,
            "abort_reason": result.abort_reason,
            "abort_code": result.abort_code,
            "abort_fields": result.abort_fields,
            "product_capacity": result.product_capacity,
            "open_capacity": result.open_capacity,
            "silent": result.silent,
            "rejected": result.rejected.iter().map(|(node,dealer,position)| json!({
                "node": node, "dealer": dealer, "position": position,
            })).collect::<Vec<_>>(),
            "ms": (result.elapsed_ms * 10.0).round() / 10.0,
            "verified": result.verified,
            // The verifier's internal detail can contain the unpacked key or
            // why a private order did not fill. Every seat receives this
            // projection, so expose integrity only, never execution content.
            "verified_detail": result.verified.map(|verified| if verified {
                "MPC output verification passed"
            } else {
                "MPC output verification failed"
            }).unwrap_or(""),
            "engine_stats": result.engine_stats,
            "inert": result.engine_stats.get("inert_behaviours").is_some(),
            "settlement": settlement.map(|settlement| json!({
                "status": settlement.status,
                "state_root": settlement.state_root,
                "automatic": settlement.automatic,
            })),
        })
    }

    fn seats_view(&self, session: &str, observer: bool) -> Value {
        json!(self
            .seats
            .values()
            .map(|seat| {
                let mine = seat.holder.as_deref() == Some(session);
                let mut value = json!({
                    "id": seat.id,
                    "kind": seat.kind,
                    "index": seat.index,
                    "mode": seat.mode(),
                    "held": seat.holder.is_some(),
                    "label": if seat.holder.is_some() { seat.label.as_str() } else { "" },
                    "mine": mine,
                    "forced_manual": seat.forced_manual,
                });
                if seat.kind == NODE && (mine || observer) {
                    value["behaviour"] = json!(self.behaviours[&seat.index]);
                }
                value
            })
            .collect::<Vec<_>>())
    }

    fn taker_view(&self, result: Option<&RoundResult>) -> Value {
        let mut value = json!({
            "portfolio": self.portfolio_view(&self.taker_portfolio),
            "reservation": self.taker_reservation,
            "pending": {
                "asset": self.request.asset,
                "qty": self.request.qty,
                "direction": self.request.direction,
                "is_real": self.request.is_real,
                "limit_price": self.request_limit,
            }
        });
        if let Some(result) = result {
            let (cost, maker) = result.unpack();
            let (price, winner) = if result.filled {
                (result.outcome.price, result.outcome.winner)
            } else {
                (None, None)
            };
            value["last"] = json!({
                "number": result.number,
                "asset": result.request.asset,
                "qty": result.request.qty,
                "direction": result.request.direction,
                "is_real": result.request.is_real,
                "mask": result.mask.to_string(),
                "price": price,
                "winner": winner,
                "unpacked_cost": cost,
                "unpacked_maker": maker,
                "eligible": result.outcome.eligible,
                "settled": result.settled,
            });
            value["settlement"] = self
                .settlements
                .iter()
                .rev()
                .find(|settlement| settlement.round == result.number)
                .map_or(Value::Null, |settlement| json!(settlement));
        }
        value
    }

    fn maker_view(&self, maker: usize, result: Option<&RoundResult>) -> Value {
        let mut value = json!({
            "policy": self.policies[maker],
            "portfolio": self.portfolio_view(&self.maker_portfolios[maker]),
            "reserve": self.maker_reserves[maker],
            "fields": FIELDS,
            "fill": Value::Null,
            "told_nothing": true,
        });
        if let Some(result) = result {
            if result.outcome.winner == Some(maker) && result.settled && !result.aborted {
                value["fill"] = json!({
                    "number": result.number,
                    "asset": result.request.asset,
                    "qty": result.request.qty,
                    "direction": result.request.direction,
                    "price": result.outcome.price,
                });
                value["told_nothing"] = json!(false);
            }
            value["settlement"] = self
                .settlements
                .iter()
                .rev()
                .find(|settlement| {
                    settlement.round == result.number && settlement.maker == Some(maker)
                })
                .map_or(Value::Null, |settlement| json!(settlement));
        }
        value
    }

    fn node_view(&self, node: usize, result: Option<&RoundResult>) -> Value {
        let Some(result) = result else {
            return json!({
                "behaviour": self.behaviours[&node], "shares": [],
                "named_me": false, "times_named": 0,
                "custody": false,
                "job": Value::Null,
            });
        };
        let settlement = self
            .settlements
            .iter()
            .rev()
            .find(|settlement| settlement.round == result.number);
        json!({
            "behaviour": self.behaviours[&node],
            "shares": result.node_shares.get(&node).cloned().unwrap_or_default(),
            "named_me": result.named.contains_key(&node),
            "times_named": result.named.get(&node).copied().unwrap_or(0),
            "rejected_me": result.rejected.iter().any(|(candidate,_,_)| *candidate == node),
            "silent_me": result.silent.contains(&node),
            "custody": false,
            "job": {
                "round": result.number,
                "request_share": result.node_shares.get(&node).and_then(|shares| shares.first()),
                "policy_share_count": self.n_makers,
                "matching": if result.aborted { "aborted" } else { "complete" },
                "proof": if result.aborted { "rejected" } else { "verified" },
                "settlement": settlement.map(|settlement| settlement.status.as_str()).unwrap_or("pending"),
                "state_root": settlement.map(|settlement| settlement.state_root.as_str()),
            },
        })
    }

    fn observer_view(&self, result: Option<&RoundResult>) -> Value {
        let mut value = json!({
            "behaviours": self.behaviours.iter().map(|(node,behaviour)| (node.to_string(),json!(behaviour))).collect::<Map<_,_>>(),
            "policies": self.policies,
            "taker_portfolio": self.portfolio_view(&self.taker_portfolio),
            "maker_portfolios": self.maker_portfolios.iter().enumerate().map(|(maker, portfolio)| json!({
                "maker": maker,
                "portfolio": self.portfolio_view(portfolio),
                "reserve": self.maker_reserves[maker],
            })).collect::<Vec<_>>(),
            "settlements": self.settlements.iter().rev().take(8).cloned().collect::<Vec<_>>(),
        });
        if let Some(result) = result {
            value["request"] = json!({
                "asset": result.request.asset,
                "qty": result.request.qty,
                "direction": result.request.direction,
                "is_real": result.request.is_real,
            });
            value["price"] = json!(result.outcome.price);
            value["winner"] = json!(result.outcome.winner);
            value["eligible"] = json!(result.outcome.eligible);
            value["mask"] = json!(result.mask.to_string());
            value["quotes"] = json!(result.outcome.quotes.iter().map(|quote| json!({
                "maker": quote.maker,
                "ask": quote.ask,
                "bid": quote.bid,
                "eligible": quote.eligible,
                "reason": quote.reason,
                "asset": result.used_policies.get(quote.maker).map(|policy| policy.asset).unwrap_or(0),
            })).collect::<Vec<_>>());
        }
        value
    }
}
