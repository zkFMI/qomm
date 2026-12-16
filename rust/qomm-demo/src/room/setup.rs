use super::*;

impl Room {
    pub fn new(
        n_makers: usize,
        n_nodes: usize,
        threshold: usize,
        input_check: bool,
        seed: u64,
    ) -> Result<Self, String> {
        Session::new(n_nodes, threshold, BTreeMap::new(), seed)?;
        let assets = default_assets();
        let mut rng = StdRng::seed_from_u64(seed);
        let policies = (0..n_makers)
            .map(|index| Policy {
                asset: (index % assets.len()) as i64,
                ask_level: rng.gen_range(-15..=15),
                spread: rng.gen_range(10..=80),
                slope: rng.gen_range(0..=3),
                invcoef: 1,
                inv: rng.gen_range(-50..=50),
                maxqty: [50, 100, 200, 500][rng.gen_range(0..4)],
                expiry: DEMO_POLICY_VALID_UNTIL,
                active: 1,
                use_ref: 1,
            })
            .collect();
        let mut seats = BTreeMap::from([(
            TAKER.into(),
            Seat {
                id: TAKER.into(),
                kind: TAKER.into(),
                index: 0,
                label: String::new(),
                holder: None,
                forced_manual: false,
            },
        )]);
        for index in 0..n_makers {
            let id = format!("maker:{index}");
            seats.insert(
                id.clone(),
                Seat {
                    id,
                    kind: MAKER.into(),
                    index,
                    label: String::new(),
                    holder: None,
                    forced_manual: false,
                },
            );
        }
        for index in 0..n_nodes {
            let id = format!("node:{index}");
            seats.insert(
                id.clone(),
                Seat {
                    id,
                    kind: NODE.into(),
                    index,
                    label: String::new(),
                    holder: None,
                    forced_manual: false,
                },
            );
        }
        let maker_portfolios = vec![Portfolio::funded(assets.len()); n_makers];
        let maker_reserves = vec![MakerReserve::default(); n_makers];
        let taker_portfolio = Portfolio::funded(assets.len());
        let request_limit = assets[0].reference + (assets[0].reference / 100).max(10);
        let mut room = Self {
            assets,
            n_makers,
            n_nodes,
            threshold,
            input_check,
            policies,
            maker_portfolios,
            maker_reserves,
            taker_portfolio,
            taker_reservation: None,
            request_limit,
            settlements: Vec::new(),
            infrastructure: json!({
                "mode": "local",
                "defmi": false,
                "participant_registry": false,
            }),
            behaviours: (0..n_nodes).map(|node| (node, HONEST.into())).collect(),
            request: Request::default(),
            seats,
            sessions: BTreeMap::new(),
            completed_takers: BTreeMap::new(),
            active_taker_session: None,
            last: None,
            history: Vec::new(),
            notices: BTreeMap::new(),
            engine: None,
            progress: crate::progress::ExecutionProgress::default(),
            phase: "idle".into(),
            phase_note: String::new(),
            phase_fields: Map::new(),
            busy: false,
            round_number: 0,
            now: 0,
            rng,
        };
        for maker in 0..room.n_makers {
            room.refresh_maker_reserve(maker)?;
        }
        Ok(room)
    }

    pub fn install_mpc_engine(
        &mut self,
        mut engine: impl MpcQuoteEngine + 'static,
    ) -> Result<(), String> {
        if engine.input_check() != self.input_check {
            return Err("the MP-SPDZ circuit input-check shape differs from the room".into());
        }
        let settlement = self.maker_preauthorization_inputs()?;
        engine.preauthorize_maker_policies(&self.policies, &settlement, self.now)?;
        self.engine = Some(Box::new(engine));
        Ok(())
    }

    /// Replace the explanatory room's bootstrap balances with the capacities
    /// read from the legal-entity participant modules.  This must happen
    /// before an MPC engine is installed: Maker policy reserves are rebuilt
    /// against those real caps, and an already queued Taker request is then
    /// restored by `drain_mpc_queue` from its signed durable envelope.
    pub fn configure_participant_capacities(
        &mut self,
        maker_capacities: &[(u64, u64)],
        taker_capacity: (u64, u64),
    ) -> Result<(), String> {
        if self.engine.is_some()
            || self.taker_reservation.is_some()
            || self.last.is_some()
            || !self.history.is_empty()
            || self.busy
        {
            return Err("participant capacities can only be configured before execution".into());
        }
        if maker_capacities.len() != self.n_makers {
            return Err("participant capacity count differs from the Maker count".into());
        }
        let convert = |(cash, inventory): (u64, u64)| -> Result<Portfolio, String> {
            Portfolio::funded_with(
                self.assets.len(),
                i64::try_from(cash)
                    .map_err(|_| "participant cash capacity exceeds the demo integer range")?,
                i64::try_from(inventory)
                    .map_err(|_| "participant inventory capacity exceeds the demo integer range")?,
            )
        };
        let replacement_makers = maker_capacities
            .iter()
            .copied()
            .map(convert)
            .collect::<Result<Vec<_>, _>>()?;
        let replacement_taker = convert(taker_capacity)?;
        let previous_makers = std::mem::replace(&mut self.maker_portfolios, replacement_makers);
        let previous_reserves = std::mem::replace(
            &mut self.maker_reserves,
            vec![MakerReserve::default(); self.n_makers],
        );
        let previous_taker = std::mem::replace(&mut self.taker_portfolio, replacement_taker);
        for maker in 0..self.n_makers {
            if let Err(error) = self.refresh_maker_reserve(maker) {
                self.maker_portfolios = previous_makers;
                self.maker_reserves = previous_reserves;
                self.taker_portfolio = previous_taker;
                return Err(error);
            }
        }
        Ok(())
    }

    /// Replace only the Taker projection with holdings reconstructed by its
    /// participant module from canonical DeFMI settlement claims. Capacity is
    /// a genesis/facility limit; it is not a current balance after prior DvP.
    pub fn configure_taker_canonical_portfolio(
        &mut self,
        cash: u64,
        inventory: &[u64],
    ) -> Result<(), String> {
        if self.engine.is_some()
            || self.taker_reservation.is_some()
            || self.last.is_some()
            || !self.history.is_empty()
            || self.busy
        {
            return Err("canonical Taker holdings can only be configured before execution".into());
        }
        if inventory.len() != self.assets.len() {
            return Err("canonical Taker inventory differs from the room asset count".into());
        }
        let replacement = Portfolio {
            cash_available: i64::try_from(cash)
                .map_err(|_| "canonical Taker cash exceeds the demo integer range")?,
            cash_reserved: 0,
            inventory_available: inventory
                .iter()
                .copied()
                .map(|value| {
                    i64::try_from(value)
                        .map_err(|_| "canonical Taker inventory exceeds the demo integer range")
                })
                .collect::<Result<Vec<_>, _>>()?,
            inventory_reserved: vec![0; inventory.len()],
        };
        replacement.validate()?;
        self.taker_portfolio = replacement;
        Ok(())
    }

    pub fn set_infrastructure(&mut self, value: Value) -> Result<(), String> {
        if !value.is_object() {
            return Err("infrastructure description must be a JSON object".into());
        }
        self.infrastructure = value;
        Ok(())
    }

    pub fn configure_input_check(&mut self, enabled: bool) -> Result<(), String> {
        if self
            .engine
            .as_ref()
            .is_some_and(|engine| engine.input_check() != enabled)
        {
            return Err(
                "changing input_check would require a different compiled MPC circuit".into(),
            );
        }
        self.input_check = enabled;
        Ok(())
    }

    pub(super) fn engine_description(&self) -> (&str, String, bool, String) {
        self.engine.as_ref().map_or_else(
            || {
                (
                    "sim",
                    "Rust share layer and zkfmi-zk decoder; tournament cleartext".into(),
                    true,
                    String::new(),
                )
            },
            |engine| {
                (
                    engine.name(),
                    engine.note(),
                    engine.robust(),
                    engine.robust_reason().into(),
                )
            },
        )
    }

    pub fn new_session(&mut self) -> String {
        // Browser identities must not repeat after a seeded room restarts or
        // consume the RNG used to generate the demo's trading inputs.
        let mut rng = rand::rngs::OsRng;
        format!("{:016x}{:08x}", rng.gen::<u64>(), rng.gen::<u32>())
    }

    pub fn claim(&mut self, session: &str, seat_id: &str, label: &str) -> (bool, String) {
        if seat_id == OBSERVER {
            self.release(session);
            self.sessions.insert(session.into(), OBSERVER.into());
            return (true, String::new());
        }
        let Some(seat) = self.seats.get(seat_id) else {
            return (false, format!("no seat called {seat_id}"));
        };
        if seat
            .holder
            .as_deref()
            .is_some_and(|holder| holder != session)
        {
            return (
                false,
                format!(
                    "{seat_id} is taken by {}",
                    if seat.label.is_empty() {
                        "someone"
                    } else {
                        &seat.label
                    }
                ),
            );
        }
        self.release(session);
        let claimed_label = {
            let seat = self.seats.get_mut(seat_id).expect("checked seat");
            seat.holder = Some(session.into());
            if !label.is_empty() {
                seat.label = label.chars().take(24).collect();
            }
            seat.label.clone()
        };
        self.sessions.insert(session.into(), seat_id.into());
        self.completed_takers.remove(session);
        self.note(
            seat_id,
            "claimed",
            "info",
            json!({"seat": seat_id, "label": claimed_label}),
        );
        (true, String::new())
    }

    pub fn release(&mut self, session: &str) {
        if let Some(previous) = self.sessions.remove(session) {
            if previous != OBSERVER {
                if let Some(seat) = self.seats.get_mut(&previous) {
                    if seat.holder.as_deref() == Some(session) {
                        seat.holder = None;
                    }
                }
            }
        }
    }

    pub fn seat_of(&self, session: &str) -> Option<&Seat> {
        self.sessions
            .get(session)
            .filter(|seat| seat.as_str() != OBSERVER)
            .and_then(|seat| self.seats.get(seat))
    }

    pub(super) fn default_limit(&self, asset: usize, direction: i64) -> i64 {
        let reference = self.assets[asset].reference;
        let margin = (reference / 100).max(10);
        if direction == BUY {
            reference.saturating_add(margin)
        } else {
            reference.saturating_sub(margin).max(1)
        }
    }

    pub(super) fn maker_cash_requirement(&self, policy: &Policy) -> Result<i64, String> {
        if policy.active == 0 || policy.maxqty <= 0 {
            return Ok(0);
        }
        let references = self
            .assets
            .iter()
            .map(|asset| asset.reference)
            .collect::<Vec<_>>();
        let mut maximum = 0_i64;
        for quantity in 1..=policy.maxqty {
            let request = Request {
                asset: policy.asset,
                qty: quantity,
                direction: SELL,
                entity: 0,
                is_real: 1,
            };
            let (_, bid) = price_one(policy, &request, &references);
            let required = quantity
                .checked_mul(bid.max(0))
                .ok_or_else(|| "Maker cash reservation overflowed".to_string())?;
            maximum = maximum.max(required);
        }
        Ok(maximum)
    }

    pub(super) fn refresh_maker_reserve(&mut self, maker: usize) -> Result<(), String> {
        let policy = self
            .policies
            .get(maker)
            .ok_or_else(|| "unknown maker".to_string())?
            .clone();
        let asset = usize::try_from(policy.asset)
            .ok()
            .filter(|asset| *asset < self.assets.len())
            .ok_or_else(|| "Maker policy names an unknown asset".to_string())?;
        let wanted_inventory = if policy.active == 0 { 0 } else { policy.maxqty };
        let wanted_cash = self.maker_cash_requirement(&policy)?;
        let policy_key = hex::encode(Sha256::digest(
            serde_json::to_vec(&policy).map_err(|error| error.to_string())?,
        ));
        let old = self
            .maker_reserves
            .get(maker)
            .ok_or_else(|| "unknown Maker reserve".to_string())?
            .clone();
        if old.policy_key == policy_key
            && old.asset == asset
            && old.standing_inventory == wanted_inventory
            && old.standing_cash == wanted_cash
        {
            // Same registered policy, same standing mandate: the remaining
            // balance already reflects the fills DeFMI and the MPC nodes carry.
            return Ok(());
        }
        let mut candidate = self
            .maker_portfolios
            .get(maker)
            .ok_or_else(|| "unknown Maker portfolio".to_string())?
            .clone();

        candidate.cash_reserved = candidate
            .cash_reserved
            .checked_sub(old.cash)
            .ok_or_else(|| "Maker cash reserve underflowed".to_string())?;
        candidate.cash_available = candidate
            .cash_available
            .checked_add(old.cash)
            .ok_or_else(|| "Maker cash release overflowed".to_string())?;
        if old.asset >= candidate.inventory_available.len() {
            return Err("stored Maker reserve names an unknown asset".into());
        }
        candidate.inventory_reserved[old.asset] = candidate.inventory_reserved[old.asset]
            .checked_sub(old.inventory)
            .ok_or_else(|| "Maker inventory reserve underflowed".to_string())?;
        candidate.inventory_available[old.asset] = candidate.inventory_available[old.asset]
            .checked_add(old.inventory)
            .ok_or_else(|| "Maker inventory release overflowed".to_string())?;

        if candidate.cash_available < wanted_cash
            || candidate.inventory_available[asset] < wanted_inventory
        {
            return Err(format!(
                "Maker {maker} cannot reserve policy maximum: needs {wanted_inventory} units and {wanted_cash} cash units"
            ));
        }
        candidate.cash_available -= wanted_cash;
        candidate.cash_reserved += wanted_cash;
        candidate.inventory_available[asset] -= wanted_inventory;
        candidate.inventory_reserved[asset] += wanted_inventory;
        candidate.validate()?;
        self.maker_portfolios[maker] = candidate;
        self.maker_reserves[maker] = MakerReserve {
            asset,
            inventory: wanted_inventory,
            cash: wanted_cash,
            standing_inventory: wanted_inventory,
            standing_cash: wanted_cash,
            policy_key,
        };
        Ok(())
    }

    pub(super) fn effective_policies(
        &self,
        request: &Request,
    ) -> (Vec<Policy>, BTreeMap<usize, String>) {
        let references = self
            .assets
            .iter()
            .map(|asset| asset.reference)
            .collect::<Vec<_>>();
        let mut policies = self.policies.clone();
        let mut reasons = BTreeMap::new();
        for (maker, policy) in policies.iter_mut().enumerate() {
            if policy.active == 0 || policy.asset != request.asset || request.qty > policy.maxqty {
                continue;
            }
            let reserve = &self.maker_reserves[maker];
            let reason = if reserve.asset != request.asset as usize {
                Some("pre-reserve belongs to another asset")
            } else if request.direction == BUY && reserve.inventory < request.qty {
                Some("pre-reserved inventory is too small")
            } else if request.direction == SELL {
                let (_, bid) = price_one(policy, request, &references);
                let needed = request.qty.checked_mul(bid.max(0));
                if needed.is_none_or(|needed| needed > reserve.cash) {
                    Some("pre-reserved cash is too small")
                } else {
                    None
                }
            } else {
                None
            };
            if let Some(reason) = reason {
                policy.active = 0;
                reasons.insert(maker, reason.to_string());
            }
        }
        (policies, reasons)
    }

    /// Sign and reserve the current Taker maximum before the RFQ enters MPC.
    /// This is the only public direct-round prerequisite; settlement never
    /// asks the Taker or Maker for another signature after a match is known.
    pub fn prepare_taker_reservation(&mut self) -> Result<(), String> {
        if self.taker_reservation.is_some() {
            return Err("the previous Taker reservation is still active".into());
        }
        if self.request.is_real == 0 {
            return Ok(());
        }
        let asset = usize::try_from(self.request.asset)
            .ok()
            .filter(|asset| *asset < self.assets.len())
            .ok_or_else(|| "Taker request names an unknown asset".to_string())?;
        if self.request_limit <= 0 {
            return Err("Taker price limit must be positive".into());
        }
        let mut portfolio = self.taker_portfolio.clone();
        let (rail, amount) = if self.request.direction == BUY {
            let amount = self
                .request
                .qty
                .checked_mul(self.request_limit)
                .ok_or_else(|| "Taker cash reservation overflowed".to_string())?;
            if portfolio.cash_available < amount {
                return Err(format!(
                    "Taker has {} cash units available but the signed limit needs {amount}",
                    portfolio.cash_available
                ));
            }
            portfolio.cash_available -= amount;
            portfolio.cash_reserved += amount;
            ("cash".to_string(), amount)
        } else {
            if portfolio.inventory_available[asset] < self.request.qty {
                return Err(format!(
                    "Taker has {} units available but the request needs {}",
                    portfolio.inventory_available[asset], self.request.qty
                ));
            }
            portfolio.inventory_available[asset] -= self.request.qty;
            portfolio.inventory_reserved[asset] += self.request.qty;
            ("inventory".to_string(), self.request.qty)
        };
        portfolio.validate()?;
        self.taker_portfolio = portfolio;
        self.taker_reservation = Some(TakerReservation {
            round: self.round_number + 1,
            asset,
            direction: self.request.direction,
            quantity: self.request.qty,
            limit_price: self.request_limit,
            amount,
            rail,
        });
        Ok(())
    }

    pub(super) fn release_taker_reservation(&mut self) -> Result<Option<TakerReservation>, String> {
        let Some(reservation) = self.taker_reservation.take() else {
            return Ok(None);
        };
        if reservation.rail == "cash" {
            self.taker_portfolio.cash_reserved = self
                .taker_portfolio
                .cash_reserved
                .checked_sub(reservation.amount)
                .ok_or_else(|| "Taker cash reserve underflowed".to_string())?;
            self.taker_portfolio.cash_available = self
                .taker_portfolio
                .cash_available
                .checked_add(reservation.amount)
                .ok_or_else(|| "Taker cash release overflowed".to_string())?;
        } else {
            self.taker_portfolio.inventory_reserved[reservation.asset] =
                self.taker_portfolio.inventory_reserved[reservation.asset]
                    .checked_sub(reservation.amount)
                    .ok_or_else(|| "Taker inventory reserve underflowed".to_string())?;
            self.taker_portfolio.inventory_available[reservation.asset] =
                self.taker_portfolio.inventory_available[reservation.asset]
                    .checked_add(reservation.amount)
                    .ok_or_else(|| "Taker inventory release overflowed".to_string())?;
        }
        self.taker_portfolio.validate()?;
        Ok(Some(reservation))
    }

    pub(super) fn portfolio_view(&self, portfolio: &Portfolio) -> Value {
        json!({
            "cash": {
                "available": portfolio.cash_available,
                "reserved": portfolio.cash_reserved,
                "total": portfolio.cash_total().unwrap_or_default(),
            },
            "inventory": self.assets.iter().enumerate().map(|(asset, market)| json!({
                "asset": asset,
                "name": market.name,
                "available": portfolio.inventory_available[asset],
                "reserved": portfolio.inventory_reserved[asset],
                "total": portfolio.inventory_total(asset).unwrap_or_default(),
            })).collect::<Vec<_>>(),
        })
    }

    pub(super) fn ledger_root(&self) -> String {
        let mut hash = Sha256::new();
        hash.update(b"QOMM:DEMO:DEFMI-STATE:v1");
        hash.update(self.round_number.to_be_bytes());
        for portfolio in self
            .maker_portfolios
            .iter()
            .chain(std::iter::once(&self.taker_portfolio))
        {
            hash.update(portfolio.cash_available.to_be_bytes());
            hash.update(portfolio.cash_reserved.to_be_bytes());
            for value in portfolio
                .inventory_available
                .iter()
                .chain(portfolio.inventory_reserved.iter())
            {
                hash.update(value.to_be_bytes());
            }
        }
        for reserve in &self.maker_reserves {
            hash.update((reserve.asset as u64).to_be_bytes());
            hash.update(reserve.inventory.to_be_bytes());
            hash.update(reserve.cash.to_be_bytes());
        }
        hex::encode(hash.finalize())
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn record_settlement(
        &mut self,
        round: u64,
        status: &str,
        reason_code: &str,
        detail: &str,
        maker: Option<usize>,
        asset: usize,
        direction: i64,
        quantity: i64,
        price: Option<i64>,
        cash: Option<i64>,
        limit_price: i64,
    ) {
        let record = SettlementRecord {
            round,
            status: status.into(),
            reason_code: reason_code.into(),
            detail: detail.into(),
            maker,
            asset,
            direction,
            quantity,
            price,
            cash,
            limit_price,
            automatic: status == "settled",
            state_root: self.ledger_root(),
        };
        if let Some(existing) = self
            .settlements
            .iter_mut()
            .find(|existing| existing.round == round)
        {
            *existing = record;
        } else {
            self.settlements.push(record);
        }
        if self.settlements.len() > 40 {
            self.settlements.drain(..self.settlements.len() - 40);
        }
    }

    pub fn set_policy(&mut self, maker: usize, values: &Value) -> Result<(), String> {
        let previous = self
            .policies
            .get(maker)
            .ok_or_else(|| "unknown maker".to_string())?
            .clone();
        let previous_portfolio = self.maker_portfolios[maker].clone();
        let previous_reserve = self.maker_reserves[maker].clone();
        let policy = self.policies.get_mut(maker).expect("checked Maker policy");
        let object = values
            .as_object()
            .ok_or_else(|| "policy values must be an object".to_string())?;
        let mut fields = policy.fields();
        for (index, name) in FIELDS.iter().enumerate() {
            if let Some(value) = object.get(*name).and_then(Value::as_i64) {
                fields[index] = value;
            }
        }
        *policy = Policy::from_fields(&fields.map(i128::from));
        policy.asset = policy
            .asset
            .clamp(0, self.assets.len().saturating_sub(1) as i64);
        policy.maxqty = policy.maxqty.clamp(0, 500);
        policy.spread = policy.spread.max(2);
        if let Err(error) = self.refresh_maker_reserve(maker) {
            self.policies[maker] = previous;
            return Err(error);
        }
        let settlement = self.maker_preauthorization_inputs()?;
        if let Some(engine) = self.engine.as_mut() {
            if let Err(error) =
                engine.preauthorize_maker_policies(&self.policies, &settlement, self.now)
            {
                self.policies[maker] = previous;
                self.maker_portfolios[maker] = previous_portfolio;
                self.maker_reserves[maker] = previous_reserve;
                return Err(format!(
                    "Maker policy was not activated because pre-trade authority failed: {error}"
                ));
            }
        }
        Ok(())
    }

    /// The Maker amounts handed to the MPC engine are the signed standing
    /// maxima, not the remaining balances: the mandate, the DeFMI pool, and the
    /// nodes' resident remainder shares are keyed by the maximum, while fills
    /// advance the pool sequence without re-signing anything.
    pub(super) fn maker_preauthorization_inputs(&self) -> Result<MpcSettlementInputs, String> {
        let settlement = MpcSettlementInputs {
            user_limit: 0,
            taker_securities_reserve: 0,
            taker_cash_reserve: 0,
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

    pub fn set_behaviour(&mut self, node: usize, behaviour: &str) -> Result<(), String> {
        if node >= self.n_nodes || !BEHAVIOURS.contains(&behaviour) {
            return Err("unknown behaviour".into());
        }
        self.behaviours.insert(node, behaviour.into());
        Ok(())
    }

    pub fn set_request(&mut self, values: &Value) -> Result<(), String> {
        let object = values
            .as_object()
            .ok_or_else(|| "request values must be an object".to_string())?;
        let previous_asset = self.request.asset;
        let previous_direction = self.request.direction;
        if let Some(value) = object.get("asset").and_then(Value::as_i64) {
            self.request.asset = value;
        }
        if let Some(value) = object.get("qty").and_then(Value::as_i64) {
            self.request.qty = value;
        }
        if let Some(value) = object.get("direction").and_then(Value::as_i64) {
            self.request.direction = value;
        }
        if let Some(value) = object.get("is_real").and_then(Value::as_i64) {
            self.request.is_real = value;
        }
        self.request.asset = self
            .request
            .asset
            .clamp(0, self.assets.len().saturating_sub(1) as i64);
        self.request.qty = self.request.qty.clamp(1, 500);
        self.request.direction = if self.request.direction == 0 {
            BUY
        } else {
            SELL
        };
        self.request.is_real = i64::from(self.request.is_real != 0);
        if previous_asset != self.request.asset || previous_direction != self.request.direction {
            self.request_limit = self.default_limit(
                usize::try_from(self.request.asset).expect("clamped request asset"),
                self.request.direction,
            );
        }
        if let Some(value) = object.get("limit_price").and_then(Value::as_i64) {
            self.request_limit = value.max(1);
        }
        Ok(())
    }

    pub fn set_forced_manual(&mut self, seat: &str, manual: bool) {
        if let Some(seat) = self.seats.get_mut(seat) {
            seat.forced_manual = manual;
        }
    }

    pub(super) fn padded(&self) -> usize {
        self.n_makers.max(1).next_power_of_two()
    }
}
