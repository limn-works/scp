//! The outlet registration policy (SCP-OUT-040, spec 05 §5.4 "Registration
//! and its policy").
//!
//! A context's [`OutletRegistrationPolicy`] decides which outlet changes an
//! `outlet:register` holder commits directly and which execute only as a
//! governance action under the governance model's approvals. Each
//! [`OutletRegistrationRule`] names the changes it reads, conditions on the
//! registration headers the change touches, and what a change it matches
//! requires. Every matching rule applies, the list has no order, and no rule
//! loosens another, so [`OutletRegistrationPolicy::route`] returns
//! [`OutletRoute::Vote`] when any matching rule requires a vote or names a
//! role the committer lacks, and [`OutletRoute::Commit`] otherwise.
//!
//! No type here has a `Default`: the policy is a required field of the
//! genesis `ContextParams` because a default would choose for the creator
//! which outlets bypass a vote (§5.4, `.docs/standards/construction.md`).

use serde::{Deserialize, Serialize};

use scp_did::Identifier;

use super::header::OutletRegistrationHeader;
use super::registration::ContextReadAreas;
use super::{MAX_OUTLET_POLICY_BYTES, MAX_OUTLET_POLICY_RULES, OutletKind};
use crate::economy::types::{Amount, CurrencyCode};

/// A kind of outlet change (§5.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OutletChange {
    /// A new `outlet_id` is registered (`OutletRegistered`).
    Add,
    /// A registered outlet's header is replaced (`OutletUpdated`).
    Update,
    /// A registered outlet is removed (`OutletRemoved`).
    Remove,
}

/// A term of the V3 preimage an Update can change (§5.4, §5.4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OutletField {
    /// `kind_byte`.
    Kind,
    /// `reads_context_byte`.
    ReadsContext,
    /// `capabilities_hash`.
    DeclaredCapabilities,
    /// `name`.
    Name,
    /// `description_hash`.
    Description,
    /// `operator_did`.
    Operator,
    /// `schema_hash`.
    Schema,
    /// `implementation_hash`.
    Implementation,
    /// `test_vectors_hash`.
    TestVectors,
    /// `cost_hash`.
    Cost,
    /// `catalog_hash`.
    Catalog,
}

/// The price a rule's `price_above` compares a cost against (§5.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutletPriceFloor {
    /// The floor's currency.
    pub currency: CurrencyCode,
    /// The floor's amount, in the currency's smallest unit.
    pub amount: Amount,
}

/// What a change a rule matches needs (§5.4).
///
/// Its JSON form is `"Vote"` or `{"Role":[…]}` (§5.13.3, "Governance
/// state").
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(into = "ApprovalWire", from = "ApprovalWire")]
pub enum OutletApproval {
    /// The change executes only as a governance action.
    Vote,
    /// The committer's role is one of `roles`, or the change executes only
    /// as a governance action.
    Role {
        /// The roles that may commit the change, ascending by UTF-8 bytes.
        roles: Vec<String>,
    },
}

/// The JSON form of [`OutletApproval`] §5.13.3 gives.
#[derive(Serialize, Deserialize)]
enum ApprovalWire {
    Vote,
    Role(Vec<String>),
}

impl From<OutletApproval> for ApprovalWire {
    fn from(approval: OutletApproval) -> Self {
        match approval {
            OutletApproval::Vote => Self::Vote,
            OutletApproval::Role { roles } => Self::Role(roles),
        }
    }
}

impl From<ApprovalWire> for OutletApproval {
    fn from(wire: ApprovalWire) -> Self {
        match wire {
            ApprovalWire::Vote => Self::Vote,
            ApprovalWire::Role(roles) => Self::Role { roles },
        }
    }
}

/// One rule of an [`OutletRegistrationPolicy`] (§5.4). A condition left
/// empty, zero, false or absent holds for every change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutletRegistrationRule {
    /// The changes the rule reads; empty reads every change.
    pub changes: Vec<OutletChange>,
    /// An Update matches only when it changes one of these terms; never
    /// holds for an Add or a Remove when set. Empty holds for any change.
    pub updated_fields: Vec<OutletField>,
    /// Holds for a header of one of these kinds; empty holds for either.
    /// Each kind's JSON form is its variant name (§5.13.3).
    #[serde(with = "kind_names")]
    pub kinds: Vec<OutletKind>,
    /// Holds for a header whose `reads_context` shares a bit with this mask;
    /// [`ContextReadAreas::NONE`] holds for any.
    pub reads_any: ContextReadAreas,
    /// Holds for a header that declares one of these capabilities; empty
    /// holds for any.
    pub capabilities_any: Vec<String>,
    /// Holds for a cost with a positive amount above the floor or in another
    /// currency; absent holds for any.
    pub price_above: Option<OutletPriceFloor>,
    /// True: holds for a cost whose payee is not the header's `operator_did`.
    pub payee_differs: bool,
    /// True: holds for a cost that carries a `cost_formula`.
    pub dynamic_price: bool,
    /// Holds for a header whose `operator_did` is not listed; absent holds
    /// for any.
    #[serde(with = "crate::serde_util::identifier_text_list_option")]
    pub operator_not_in: Option<Vec<Identifier>>,
    /// What a change the rule matches needs.
    pub requires: OutletApproval,
}

/// A list of [`OutletKind`] whose JSON form is each variant's name,
/// `"Action"` or `"Query"` (§5.13.3), where `OutletKind`'s own serde form
/// is lowercase.
mod kind_names {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    use super::OutletKind;

    #[derive(Serialize, Deserialize)]
    enum KindName {
        Query,
        Action,
    }

    pub fn serialize<S: Serializer>(
        kinds: &[OutletKind],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        kinds
            .iter()
            .map(|kind| match kind {
                OutletKind::Query => KindName::Query,
                OutletKind::Action => KindName::Action,
            })
            .collect::<Vec<_>>()
            .serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<OutletKind>, D::Error> {
        Ok(Vec::<KindName>::deserialize(deserializer)?
            .into_iter()
            .map(|name| match name {
                KindName::Query => OutletKind::Query,
                KindName::Action => OutletKind::Action,
            })
            .collect())
    }
}

/// Why a policy is refused (§5.4, §5.12.3.5 general rule 7, §9.18.10).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OutletPolicyError {
    /// More than [`MAX_OUTLET_POLICY_RULES`] rules.
    #[error("the policy holds {actual} rules (max {max})", max = MAX_OUTLET_POLICY_RULES)]
    TooManyRules {
        /// The rule count.
        actual: usize,
    },
    /// The RFC 8785 form exceeds [`MAX_OUTLET_POLICY_BYTES`].
    #[error("the policy's RFC 8785 form is {actual} bytes (max {max})", max = MAX_OUTLET_POLICY_BYTES)]
    TooLarge {
        /// The length of the RFC 8785 form.
        actual: usize,
    },
    /// A list is not in ascending order of its elements' RFC 8785 forms, or
    /// repeats one (general rule 7).
    #[error("policy list {list} is out of order or repeats an element")]
    ListOrder {
        /// The list, `rules` or the name of a rule's field.
        list: &'static str,
    },
    /// A value has no RFC 8785 form.
    #[error("the policy has no RFC 8785 form: {0}")]
    Canonical(String),
}

/// A context's outlet registration policy (§5.4): at most
/// [`MAX_OUTLET_POLICY_RULES`] rules whose RFC 8785 form is at most
/// [`MAX_OUTLET_POLICY_BYTES`], every list in general rule 7's order.
///
/// [`Self::try_new`] and the decoder are the only constructors, and both
/// check every bound.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "PolicyWire")]
pub struct OutletRegistrationPolicy {
    rules: Vec<OutletRegistrationRule>,
}

/// The decoded form of a policy before its bounds are checked.
#[derive(Deserialize)]
struct PolicyWire {
    rules: Vec<OutletRegistrationRule>,
}

impl TryFrom<PolicyWire> for OutletRegistrationPolicy {
    type Error = OutletPolicyError;

    fn try_from(wire: PolicyWire) -> Result<Self, OutletPolicyError> {
        Self::try_new(wire.rules)
    }
}

/// The outlet change a policy routes, with every header it touches.
#[derive(Debug, Clone, Copy)]
pub enum OutletChangeHeaders<'a> {
    /// The header an Add registers.
    Add(&'a OutletRegistrationHeader),
    /// The header an Update replaces, and the one replacing it.
    Update {
        /// The registered header.
        replaced: &'a OutletRegistrationHeader,
        /// The header that replaces it.
        replacing: &'a OutletRegistrationHeader,
    },
    /// The header a Remove removes.
    Remove(&'a OutletRegistrationHeader),
}

impl OutletChangeHeaders<'_> {
    const fn change(&self) -> OutletChange {
        match self {
            Self::Add(_) => OutletChange::Add,
            Self::Update { .. } => OutletChange::Update,
            Self::Remove(_) => OutletChange::Remove,
        }
    }

    fn headers(&self) -> Vec<&OutletRegistrationHeader> {
        match *self {
            Self::Add(header) | Self::Remove(header) => vec![header],
            Self::Update {
                replaced,
                replacing,
            } => vec![replaced, replacing],
        }
    }
}

/// The path a policy sends an outlet change down (§5.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutletRoute {
    /// The change executes only as a `RegisterOutlet` or `RemoveOutlet`
    /// governance action under the governance model's approvals.
    Vote,
    /// A holder of `outlet:register` sends it as an outlet Commit.
    Commit,
}

impl OutletRegistrationPolicy {
    /// Checks `rules` against every bound of §5.4 and §5.12.3.5.
    ///
    /// # Errors
    ///
    /// [`OutletPolicyError::TooManyRules`] above 32 rules,
    /// [`OutletPolicyError::ListOrder`] for the first list out of general
    /// rule 7's order, and [`OutletPolicyError::TooLarge`] for an RFC 8785
    /// form above 4,096 bytes.
    pub fn try_new(rules: Vec<OutletRegistrationRule>) -> Result<Self, OutletPolicyError> {
        if rules.len() > MAX_OUTLET_POLICY_RULES {
            return Err(OutletPolicyError::TooManyRules {
                actual: rules.len(),
            });
        }
        for rule in &rules {
            check_rule_lists(rule)?;
        }
        ascending("rules", &rules)?;
        let policy = Self { rules };
        let actual = canonical(&policy)?.len();
        if actual > MAX_OUTLET_POLICY_BYTES {
            return Err(OutletPolicyError::TooLarge { actual });
        }
        Ok(policy)
    }

    /// The rules, in general rule 7's order.
    #[must_use]
    pub fn rules(&self) -> &[OutletRegistrationRule] {
        &self.rules
    }

    /// The path `change` takes when `committer_role` commits it (§5.4).
    ///
    /// [`OutletRoute::Vote`] when a matching rule requires `Vote`, or a
    /// matching `Role` rule omits `committer_role`; [`OutletRoute::Commit`]
    /// otherwise, including when no rule matches.
    #[must_use]
    pub fn route(&self, change: &OutletChangeHeaders<'_>, committer_role: &str) -> OutletRoute {
        let vote = self
            .rules
            .iter()
            .filter(|rule| rule.matches(change))
            .any(|rule| match &rule.requires {
                OutletApproval::Vote => true,
                OutletApproval::Role { roles } => !roles.iter().any(|role| role == committer_role),
            });
        if vote {
            OutletRoute::Vote
        } else {
            OutletRoute::Commit
        }
    }
}

impl OutletRegistrationRule {
    /// Whether the rule matches `change`: the change is one of `changes`,
    /// `updated_fields` holds, and one header the change touches meets every
    /// header condition.
    fn matches(&self, change: &OutletChangeHeaders<'_>) -> bool {
        (self.changes.is_empty() || self.changes.contains(&change.change()))
            && self.updated_fields_hold(change)
            && change
                .headers()
                .into_iter()
                .any(|header| self.header_conditions_hold(header))
    }

    fn updated_fields_hold(&self, change: &OutletChangeHeaders<'_>) -> bool {
        if self.updated_fields.is_empty() {
            return true;
        }
        match *change {
            OutletChangeHeaders::Update {
                replaced,
                replacing,
            } => self
                .updated_fields
                .iter()
                .any(|field| replaced.term_differs(replacing, *field)),
            OutletChangeHeaders::Add(_) | OutletChangeHeaders::Remove(_) => false,
        }
    }

    fn header_conditions_hold(&self, header: &OutletRegistrationHeader) -> bool {
        let cost = header.cost();
        (self.kinds.is_empty() || self.kinds.contains(&header.kind()))
            && (self.reads_any == ContextReadAreas::NONE
                || self.reads_any.intersects(header.reads_context()))
            && (self.capabilities_any.is_empty()
                || self
                    .capabilities_any
                    .iter()
                    .any(|capability| header.declared_capabilities().contains(capability)))
            && self.price_above.as_ref().is_none_or(|floor| {
                cost.is_some_and(|cost| {
                    cost.amount.0 > 0
                        && (cost.currency != floor.currency || cost.amount.0 > floor.amount.0)
                })
            })
            && (!self.payee_differs
                || cost.is_some_and(|cost| cost.payee != *header.operator_did()))
            && (!self.dynamic_price || cost.is_some_and(|cost| cost.cost_formula.is_some()))
            && self.operator_not_in.as_ref().is_none_or(|listed| {
                !listed
                    .iter()
                    .any(|identifier| identifier.to_string() == header.operator_did().0)
            })
    }
}

/// Every list of `rule` in general rule 7's order with no repeat.
fn check_rule_lists(rule: &OutletRegistrationRule) -> Result<(), OutletPolicyError> {
    ascending("changes", &rule.changes)?;
    ascending("updated_fields", &rule.updated_fields)?;
    ascending("kinds", &rule.kinds)?;
    ascending("capabilities_any", &rule.capabilities_any)?;
    if let Some(operators) = &rule.operator_not_in {
        let texts: Vec<String> = operators.iter().map(ToString::to_string).collect();
        ascending("operator_not_in", &texts)?;
    }
    if let OutletApproval::Role { roles } = &rule.requires {
        ascending("requires", roles)?;
    }
    Ok(())
}

/// `list` is in strictly ascending order of its elements' RFC 8785 forms.
fn ascending<T: Serialize>(list: &'static str, items: &[T]) -> Result<(), OutletPolicyError> {
    let forms = items.iter().map(canonical).collect::<Result<Vec<_>, _>>()?;
    if forms.windows(2).all(|pair| matches!(pair, [a, b] if a < b)) {
        Ok(())
    } else {
        Err(OutletPolicyError::ListOrder { list })
    }
}

fn canonical<T: Serialize>(value: &T) -> Result<Vec<u8>, OutletPolicyError> {
    crate::jcs::to_vec(value).map_err(OutletPolicyError::Canonical)
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]
mod tests {
    use scp_did::DID;

    use super::*;
    use crate::context::outlets::registry::{OutletCost, OutletSchema};
    use crate::context::outlets::{OutletId, OutletRegistration, OutletRegistrationTerms};
    use crate::test_kel::{Identity, incept, key};

    fn operator() -> Identity {
        incept(0x31, 1, 0x33).unwrap()
    }

    fn usd() -> CurrencyCode {
        CurrencyCode::from_code("USD").unwrap()
    }

    /// An Action outlet reading messages, declaring `messages:read`, priced
    /// 100 USD to its operator, with no formula.
    fn base_terms() -> OutletRegistrationTerms {
        let op = operator();
        OutletRegistrationTerms {
            outlet_id: OutletId::from("search"),
            kind: OutletKind::Action,
            reads_context: ContextReadAreas::MESSAGES,
            declared_capabilities: vec!["messages:read".to_owned()],
            name: "Search".to_owned(),
            description: "Searches the web.".to_owned(),
            operator_did: DID::from(op.identifier.to_string()),
            schema: OutletSchema::new(
                serde_json::json!({"type": "object"}),
                serde_json::json!({"type": "object"}),
            ),
            implementation_hash: [7; 32],
            test_vectors: Vec::new(),
            cost: Some(OutletCost {
                amount: Amount(100),
                currency: usd(),
                payee: DID::from(op.identifier.to_string()),
                cost_formula: None,
            }),
            message_catalog: Vec::new(),
            registered_at: 1_700_000_000,
        }
    }

    /// The header of [`base_terms`] after `edit`.
    fn header(edit: impl FnOnce(&mut OutletRegistrationTerms)) -> OutletRegistrationHeader {
        let mut terms = base_terms();
        edit(&mut terms);
        OutletRegistration::sign(terms, operator().head, &key(1))
            .unwrap()
            .header()
    }

    /// A rule that sets no condition and requires a vote.
    fn open_rule() -> OutletRegistrationRule {
        OutletRegistrationRule {
            changes: Vec::new(),
            updated_fields: Vec::new(),
            kinds: Vec::new(),
            reads_any: ContextReadAreas::NONE,
            capabilities_any: Vec::new(),
            price_above: None,
            payee_differs: false,
            dynamic_price: false,
            operator_not_in: None,
            requires: OutletApproval::Vote,
        }
    }

    fn policy(rules: Vec<OutletRegistrationRule>) -> OutletRegistrationPolicy {
        OutletRegistrationPolicy::try_new(rules).unwrap()
    }

    /// The route of adding `header` under one rule.
    fn add(rule: OutletRegistrationRule, header: &OutletRegistrationHeader) -> OutletRoute {
        policy(vec![rule]).route(&OutletChangeHeaders::Add(header), "admin")
    }

    #[test]
    fn an_empty_policy_commits_every_change() {
        let h = header(|_| {});
        let p = policy(Vec::new());
        for change in [
            OutletChangeHeaders::Add(&h),
            OutletChangeHeaders::Update {
                replaced: &h,
                replacing: &h,
            },
            OutletChangeHeaders::Remove(&h),
        ] {
            assert_eq!(p.route(&change, "admin"), OutletRoute::Commit);
        }
    }

    #[test]
    fn a_rule_with_no_condition_sends_every_change_to_a_vote() {
        let h = header(|_| {});
        let p = policy(vec![open_rule()]);
        for change in [
            OutletChangeHeaders::Add(&h),
            OutletChangeHeaders::Update {
                replaced: &h,
                replacing: &h,
            },
            OutletChangeHeaders::Remove(&h),
        ] {
            assert_eq!(p.route(&change, "admin"), OutletRoute::Vote);
        }
    }

    #[test]
    fn changes_holds_only_for_a_listed_change() {
        let h = header(|_| {});
        let p = policy(vec![OutletRegistrationRule {
            changes: vec![OutletChange::Remove],
            ..open_rule()
        }]);
        assert_eq!(
            p.route(&OutletChangeHeaders::Add(&h), "admin"),
            OutletRoute::Commit
        );
        assert_eq!(
            p.route(&OutletChangeHeaders::Remove(&h), "admin"),
            OutletRoute::Vote
        );
    }

    #[test]
    fn updated_fields_holds_for_an_update_changing_a_named_term_only() {
        let p = policy(vec![OutletRegistrationRule {
            updated_fields: vec![OutletField::Name],
            ..open_rule()
        }]);
        let before = header(|_| {});
        let renamed = header(|t| t.name = "Find".to_owned());
        let redescribed = header(|t| t.description = "Finds pages.".to_owned());
        let update = |replacing| OutletChangeHeaders::Update {
            replaced: &before,
            replacing,
        };
        assert_eq!(p.route(&update(&renamed), "admin"), OutletRoute::Vote);
        assert_eq!(p.route(&update(&redescribed), "admin"), OutletRoute::Commit);
        assert_eq!(
            p.route(&OutletChangeHeaders::Add(&renamed), "admin"),
            OutletRoute::Commit
        );
        assert_eq!(
            p.route(&OutletChangeHeaders::Remove(&renamed), "admin"),
            OutletRoute::Commit
        );
    }

    /// An edit to registration terms.
    type Edit = fn(&mut OutletRegistrationTerms);

    #[test]
    fn each_updated_field_reads_its_own_term() {
        let before = header(|_| {});
        let cases: [(OutletField, Edit); 11] = [
            (OutletField::Kind, |t| {
                t.kind = OutletKind::Query;
                t.cost = None;
            }),
            (OutletField::ReadsContext, |t| {
                t.reads_context = ContextReadAreas::ALL;
            }),
            (OutletField::DeclaredCapabilities, |t| {
                t.declared_capabilities.clear();
            }),
            (OutletField::Name, |t| t.name = "Find".to_owned()),
            (OutletField::Description, |t| t.description = "x".to_owned()),
            (OutletField::Operator, |t| {
                t.operator_did = DID::from("did:dht:other");
            }),
            (OutletField::Schema, |t| {
                t.schema = t
                    .schema
                    .clone()
                    .with_aggregate_schema(serde_json::json!({}));
            }),
            (OutletField::Implementation, |t| {
                t.implementation_hash = [8; 32];
            }),
            (OutletField::TestVectors, |t| {
                t.test_vectors = vec![crate::context::outlets::OutletTestVector {
                    input: serde_json::json!({}),
                    expected_output: serde_json::json!({}),
                    description: "d".to_owned(),
                }];
            }),
            (OutletField::Cost, |t| t.cost = None),
            (OutletField::Catalog, |t| {
                t.message_catalog = vec![
                    crate::context::outlets::message_catalog::MessageTemplate::try_new("k", "t")
                        .unwrap(),
                ];
            }),
        ];
        for (field, edit) in cases {
            let after = header(edit);
            for other in [
                OutletField::Kind,
                OutletField::ReadsContext,
                OutletField::DeclaredCapabilities,
                OutletField::Name,
                OutletField::Description,
                OutletField::Operator,
                OutletField::Schema,
                OutletField::Implementation,
                OutletField::TestVectors,
                OutletField::Cost,
                OutletField::Catalog,
            ] {
                let p = policy(vec![OutletRegistrationRule {
                    updated_fields: vec![other],
                    ..open_rule()
                }]);
                let route = p.route(
                    &OutletChangeHeaders::Update {
                        replaced: &before,
                        replacing: &after,
                    },
                    "admin",
                );
                let changed =
                    other == field || (field == OutletField::Kind && other == OutletField::Cost);
                let want = if changed {
                    OutletRoute::Vote
                } else {
                    OutletRoute::Commit
                };
                assert_eq!(route, want, "edit {field:?}, rule {other:?}");
            }
        }
    }

    #[test]
    fn kinds_holds_for_a_listed_kind() {
        let rule = OutletRegistrationRule {
            kinds: vec![OutletKind::Query],
            ..open_rule()
        };
        let query = header(|t| {
            t.kind = OutletKind::Query;
            t.cost = None;
        });
        assert_eq!(add(rule.clone(), &header(|_| {})), OutletRoute::Commit);
        assert_eq!(add(rule, &query), OutletRoute::Vote);
    }

    #[test]
    fn reads_any_holds_for_a_shared_bit() {
        let rule = OutletRegistrationRule {
            reads_any: ContextReadAreas::EVENT_LOG,
            ..open_rule()
        };
        let both = header(|t| {
            t.reads_context = ContextReadAreas::MESSAGES.union(ContextReadAreas::EVENT_LOG);
        });
        assert_eq!(add(rule.clone(), &header(|_| {})), OutletRoute::Commit);
        assert_eq!(add(rule, &both), OutletRoute::Vote);
    }

    #[test]
    fn capabilities_any_holds_for_a_declared_capability() {
        let rule = OutletRegistrationRule {
            capabilities_any: vec!["outlet:register".to_owned()],
            ..open_rule()
        };
        let declaring = header(|t| t.declared_capabilities.push("outlet:register".to_owned()));
        assert_eq!(add(rule.clone(), &header(|_| {})), OutletRoute::Commit);
        assert_eq!(add(rule, &declaring), OutletRoute::Vote);
    }

    fn priced(amount: u64, currency: &str) -> OutletRegistrationHeader {
        header(|t| {
            if let Some(cost) = &mut t.cost {
                cost.amount = Amount(amount);
                cost.currency = CurrencyCode::from_code(currency).unwrap();
            }
        })
    }

    #[test]
    fn price_above_holds_above_the_floor_in_its_currency() {
        let rule = OutletRegistrationRule {
            price_above: Some(OutletPriceFloor {
                currency: usd(),
                amount: Amount(100),
            }),
            ..open_rule()
        };
        assert_eq!(add(rule.clone(), &priced(100, "USD")), OutletRoute::Commit);
        assert_eq!(add(rule.clone(), &priced(101, "USD")), OutletRoute::Vote);
        assert_eq!(add(rule, &header(|t| t.cost = None)), OutletRoute::Commit);
    }

    #[test]
    fn price_above_holds_for_a_positive_cost_in_another_currency() {
        let rule = OutletRegistrationRule {
            price_above: Some(OutletPriceFloor {
                currency: usd(),
                amount: Amount(100),
            }),
            ..open_rule()
        };
        assert_eq!(add(rule.clone(), &priced(1, "EUR")), OutletRoute::Vote);
        assert_eq!(add(rule, &priced(0, "EUR")), OutletRoute::Commit);
    }

    #[test]
    fn payee_differs_holds_for_a_payee_other_than_the_operator() {
        let rule = OutletRegistrationRule {
            payee_differs: true,
            ..open_rule()
        };
        let elsewhere = header(|t| {
            if let Some(cost) = &mut t.cost {
                cost.payee = DID::from("did:dht:payee");
            }
        });
        assert_eq!(add(rule.clone(), &header(|_| {})), OutletRoute::Commit);
        assert_eq!(add(rule.clone(), &elsewhere), OutletRoute::Vote);
        assert_eq!(add(rule, &header(|t| t.cost = None)), OutletRoute::Commit);
    }

    #[test]
    fn dynamic_price_holds_for_a_cost_formula() {
        let rule = OutletRegistrationRule {
            dynamic_price: true,
            ..open_rule()
        };
        let formula = header(|t| {
            if let Some(cost) = &mut t.cost {
                cost.cost_formula = Some("per_token".to_owned());
            }
        });
        assert_eq!(add(rule.clone(), &header(|_| {})), OutletRoute::Commit);
        assert_eq!(add(rule, &formula), OutletRoute::Vote);
    }

    #[test]
    fn operator_not_in_holds_for_an_unlisted_operator() {
        let rule = OutletRegistrationRule {
            operator_not_in: Some(vec![operator().identifier]),
            ..open_rule()
        };
        let other = incept(0x41, 1, 0x43).unwrap().identifier;
        let foreign = header(|t| t.operator_did = DID::from(other.to_string()));
        assert_eq!(add(rule.clone(), &header(|_| {})), OutletRoute::Commit);
        assert_eq!(add(rule, &foreign), OutletRoute::Vote);
    }

    #[test]
    fn an_update_matches_through_either_header() {
        let rule = OutletRegistrationRule {
            reads_any: ContextReadAreas::EVENT_LOG,
            ..open_rule()
        };
        let p = policy(vec![rule]);
        let narrow = header(|_| {});
        let wide = header(|t| t.reads_context = ContextReadAreas::ALL);
        for (replaced, replacing) in [(&narrow, &wide), (&wide, &narrow)] {
            assert_eq!(
                p.route(
                    &OutletChangeHeaders::Update {
                        replaced,
                        replacing
                    },
                    "admin"
                ),
                OutletRoute::Vote
            );
        }
    }

    #[test]
    fn header_conditions_hold_only_when_one_header_meets_them_all() {
        let p = policy(vec![OutletRegistrationRule {
            kinds: vec![OutletKind::Query],
            capabilities_any: vec!["outlet:register".to_owned()],
            ..open_rule()
        }]);
        let query = header(|t| {
            t.kind = OutletKind::Query;
            t.cost = None;
        });
        let declaring = header(|t| t.declared_capabilities.push("outlet:register".to_owned()));
        let both = header(|t| {
            t.kind = OutletKind::Query;
            t.cost = None;
            t.declared_capabilities.push("outlet:register".to_owned());
        });
        let split = OutletChangeHeaders::Update {
            replaced: &query,
            replacing: &declaring,
        };
        assert_eq!(p.route(&split, "admin"), OutletRoute::Commit);
        assert_eq!(
            p.route(&OutletChangeHeaders::Add(&both), "admin"),
            OutletRoute::Vote
        );
    }

    fn role_rule(roles: &[&str]) -> OutletRegistrationRule {
        OutletRegistrationRule {
            requires: OutletApproval::Role {
                roles: roles.iter().map(|role| (*role).to_owned()).collect(),
            },
            ..open_rule()
        }
    }

    #[test]
    fn a_role_rule_commits_for_a_listed_role_and_votes_otherwise() {
        let h = header(|_| {});
        let p = policy(vec![role_rule(&["admin", "operator"])]);
        assert_eq!(
            p.route(&OutletChangeHeaders::Add(&h), "admin"),
            OutletRoute::Commit
        );
        assert_eq!(
            p.route(&OutletChangeHeaders::Add(&h), "member"),
            OutletRoute::Vote
        );
    }

    #[test]
    fn a_vote_rule_and_a_role_rule_both_matching_send_the_change_to_a_vote() {
        let h = header(|_| {});
        let p = policy(vec![
            OutletRegistrationRule {
                kinds: vec![OutletKind::Action],
                ..open_rule()
            },
            role_rule(&["admin"]),
        ]);
        assert_eq!(
            p.route(&OutletChangeHeaders::Add(&h), "admin"),
            OutletRoute::Vote
        );
    }

    #[test]
    fn every_matching_role_rule_must_list_the_role() {
        let h = header(|_| {});
        let p = policy(vec![
            role_rule(&["admin", "operator"]),
            role_rule(&["admin"]),
        ]);
        assert_eq!(
            p.route(&OutletChangeHeaders::Add(&h), "admin"),
            OutletRoute::Commit
        );
        assert_eq!(
            p.route(&OutletChangeHeaders::Add(&h), "operator"),
            OutletRoute::Vote
        );
    }

    /// `n` distinct rules in ascending order of their RFC 8785 forms.
    fn rules(n: u8) -> Vec<OutletRegistrationRule> {
        let mut rules: Vec<OutletRegistrationRule> = (0..n)
            .map(|i| OutletRegistrationRule {
                capabilities_any: vec![format!("custom:r{i:02}")],
                ..open_rule()
            })
            .collect();
        rules.sort_by_key(|rule| crate::jcs::to_vec(rule).unwrap());
        rules
    }

    /// 33 rules are refused by count before their size is read: their RFC
    /// 8785 form also exceeds 4,096 bytes, so a missing count check would
    /// surface as [`OutletPolicyError::TooLarge`].
    #[test]
    fn thirty_three_rules_are_refused_by_count() {
        assert_eq!(
            OutletRegistrationPolicy::try_new(rules(33)),
            Err(OutletPolicyError::TooManyRules { actual: 33 })
        );
    }

    /// The RFC 8785 form of a policy holding [`open_rule`] with one
    /// `capabilities_any` entry of `len` bytes of `a`, written out from
    /// §5.13.3's rule object.
    fn sized_form(len: usize) -> String {
        format!(
            "{{\"rules\":[{{\"capabilities_any\":[\"{}\"],\"changes\":[],\"dynamic_price\":false,\
             \"kinds\":[],\"operator_not_in\":null,\"payee_differs\":false,\"price_above\":null,\
             \"reads_any\":0,\"requires\":\"Vote\",\"updated_fields\":[]}}]}}",
            "a".repeat(len)
        )
    }

    fn sized_policy(len: usize) -> Result<OutletRegistrationPolicy, OutletPolicyError> {
        OutletRegistrationPolicy::try_new(vec![OutletRegistrationRule {
            capabilities_any: vec!["a".repeat(len)],
            ..open_rule()
        }])
    }

    #[test]
    fn a_4096_byte_form_is_accepted_and_4097_refused() {
        let base = sized_form(0).len();
        let at_bound = sized_policy(4096 - base).unwrap();
        assert_eq!(
            crate::jcs::to_vec(&at_bound).unwrap(),
            sized_form(4096 - base).into_bytes()
        );
        assert_eq!(
            sized_policy(4097 - base),
            Err(OutletPolicyError::TooLarge { actual: 4097 })
        );
    }

    #[test]
    fn the_policy_takes_section_5_13_3s_json_form() {
        let p = policy(vec![
            OutletRegistrationRule {
                changes: vec![OutletChange::Add, OutletChange::Update],
                updated_fields: vec![OutletField::Cost, OutletField::Kind],
                reads_any: ContextReadAreas::MESSAGES.union(ContextReadAreas::MEMBERSHIP),
                price_above: Some(OutletPriceFloor {
                    currency: usd(),
                    amount: Amount(100),
                }),
                payee_differs: true,
                dynamic_price: true,
                requires: OutletApproval::Role {
                    roles: vec!["admin".to_owned(), "operator".to_owned()],
                },
                ..open_rule()
            },
            OutletRegistrationRule {
                kinds: vec![OutletKind::Action],
                ..open_rule()
            },
        ]);
        let want = concat!(
            r#"{"rules":[{"capabilities_any":[],"changes":["Add","Update"],"dynamic_price":true,"#,
            r#""kinds":[],"operator_not_in":null,"payee_differs":true,"#,
            r#""price_above":{"amount":"100","currency":"USD"},"reads_any":5,"#,
            r#""requires":{"Role":["admin","operator"]},"updated_fields":["Cost","Kind"]},"#,
            r#"{"capabilities_any":[],"changes":[],"dynamic_price":false,"kinds":["Action"],"#,
            r#""operator_not_in":null,"payee_differs":false,"price_above":null,"reads_any":0,"#,
            r#""requires":"Vote","updated_fields":[]}]}"#,
        );
        assert_eq!(crate::jcs::to_string(&p).unwrap(), want);
        let decoded: OutletRegistrationPolicy = serde_json::from_str(want).unwrap();
        assert_eq!(decoded, p);
    }

    #[test]
    fn operator_not_in_takes_identifier_text_and_refuses_other_text() {
        let op = operator().identifier;
        let p = policy(vec![OutletRegistrationRule {
            operator_not_in: Some(vec![op]),
            ..open_rule()
        }]);
        let json = crate::jcs::to_string(&p).unwrap();
        assert!(
            json.contains(&format!("\"operator_not_in\":[\"{op}\"]")),
            "{json}"
        );
        let other = json.replace(&op.to_string(), "did:dht:operator");
        assert!(serde_json::from_str::<OutletRegistrationPolicy>(&other).is_err());
    }

    #[test]
    fn the_decoder_runs_every_bound() {
        let json = serde_json::to_string(&serde_json::json!({
            "rules": rules(33)
        }))
        .unwrap();
        let err = serde_json::from_str::<OutletRegistrationPolicy>(&json).unwrap_err();
        assert!(
            err.to_string()
                .contains(&OutletPolicyError::TooManyRules { actual: 33 }.to_string()),
            "{err}"
        );
    }

    #[test]
    fn a_list_out_of_order_is_refused() {
        let cases: [(OutletRegistrationRule, &str); 6] = [
            (
                OutletRegistrationRule {
                    changes: vec![OutletChange::Update, OutletChange::Add],
                    ..open_rule()
                },
                "changes",
            ),
            (
                OutletRegistrationRule {
                    updated_fields: vec![OutletField::Name, OutletField::Cost],
                    ..open_rule()
                },
                "updated_fields",
            ),
            (
                OutletRegistrationRule {
                    kinds: vec![OutletKind::Query, OutletKind::Action],
                    ..open_rule()
                },
                "kinds",
            ),
            (
                OutletRegistrationRule {
                    capabilities_any: vec!["messages:read".to_owned(), "member:invite".to_owned()],
                    ..open_rule()
                },
                "capabilities_any",
            ),
            (
                OutletRegistrationRule {
                    operator_not_in: Some({
                        let mut ids = vec![
                            operator().identifier,
                            incept(0x41, 1, 0x43).unwrap().identifier,
                        ];
                        ids.sort_by_key(ToString::to_string);
                        ids.reverse();
                        ids
                    }),
                    ..open_rule()
                },
                "operator_not_in",
            ),
            (role_rule(&["operator", "admin"]), "requires"),
        ];
        for (rule, list) in cases {
            assert_eq!(
                OutletRegistrationPolicy::try_new(vec![rule]),
                Err(OutletPolicyError::ListOrder { list })
            );
        }
    }

    #[test]
    fn a_repeated_element_is_refused() {
        assert_eq!(
            OutletRegistrationPolicy::try_new(vec![OutletRegistrationRule {
                kinds: vec![OutletKind::Action, OutletKind::Action],
                ..open_rule()
            }]),
            Err(OutletPolicyError::ListOrder { list: "kinds" })
        );
        assert_eq!(
            OutletRegistrationPolicy::try_new(vec![open_rule(), open_rule()]),
            Err(OutletPolicyError::ListOrder { list: "rules" })
        );
    }

    #[test]
    fn rules_out_of_order_are_refused() {
        let mut rules = rules(2);
        rules.reverse();
        assert_eq!(
            OutletRegistrationPolicy::try_new(rules),
            Err(OutletPolicyError::ListOrder { list: "rules" })
        );
    }
}
