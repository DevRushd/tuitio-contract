use soroban_sdk::contracterror;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum EscrowError {
    /// `initialize` has already been called on this contract instance.
    AlreadyInitialized = 1,
    /// A public function was called before `initialize`.
    NotInitialized = 2,
    /// No grant exists under the supplied id.
    GrantNotFound = 3,
    /// The term index is outside the grant's term count.
    TermNotFound = 4,
    /// The named institution is not `Verified` in the registry.
    InstitutionNotVerified = 5,
    /// `term_amount` was zero or negative.
    InvalidAmount = 6,
    /// `terms_total` was zero.
    InvalidTermCount = 7,
    /// The grant is cancelled or already completed.
    GrantNotActive = 8,
    /// The term is not awaiting attestation.
    TermNotPending = 9,
    /// The term has not been attested by the institution.
    TermNotAttested = 10,
    /// The term is not under dispute.
    TermNotDisputed = 11,
    /// Terms must be settled in order; this is not the grant's next term.
    OutOfOrderTerm = 12,
    /// The sponsor's dispute window has not yet elapsed.
    DisputeWindowOpen = 13,
    /// The sponsor's dispute window has already closed.
    DisputeWindowClosed = 14,
    /// `term_amount * terms_total` overflowed i128.
    Overflow = 15,
    /// A term is attested or disputed, so the grant cannot be cancelled yet.
    SettlementInFlight = 16,
    /// The configured dispute window was zero or outside the allowed range.
    InvalidDisputeWindow = 17,
    /// A batch operation received more grant ids than it supports.
    BatchTooLarge = 18,
    /// An evidence hash was empty or exceeded `MAX_EVIDENCE_HASH_LEN`.
    InvalidEvidenceHash = 19,
    /// No template exists under the supplied id.
    TemplateNotFound = 20,
    /// The configured maximum batch size was zero or above the allowed ceiling.
    InvalidBatchSize = 21,
    /// The circuit breaker is engaged.
    ContractPaused = 22,
    /// Caller is not an authorized multi-signature signer.
    NotASigner = 23,
    /// The threshold was zero or exceeded the signer count.
    InvalidThreshold = 24,
    /// The signer is already in the authorized set.
    DuplicateSigner = 25,
    /// The signer is not in the authorized set.
    SignerNotFound = 26,
    /// No proposal exists under the supplied id.
    ProposalNotFound = 27,
    /// The proposal's execution window has elapsed.
    ProposalExpired = 28,
    /// The proposal has already been executed.
    ProposalAlreadyExecuted = 29,
    /// The proposal was cancelled.
    ProposalCancelled = 30,
    /// The proposal belongs to an earlier signer epoch.
    ProposalStale = 31,
    /// This signer already approved the proposal.
    AlreadyApproved = 32,
    /// The proposal has fewer approvals than the configured threshold.
    ThresholdNotMet = 33,
    /// The operation is not valid for the current state.
    InvalidOperation = 34,
    /// The operation requires the multi-signature authority.
    MultiSigRequired = 35,
    /// Caller is not the mediator assigned to this dispute.
    NotMediator = 36,
    /// No mediator is configured, so tier 2 cannot be entered.
    NoMediatorConfigured = 37,
    /// A mediator is configured, so tier 2 must be attempted first.
    MediatorRequired = 38,
    /// The dispute is not at the tier this operation requires.
    InvalidDisputeTier = 39,
    /// The current tier's deadline has not been reached.
    TierDeadlineNotReached = 40,
    /// The current tier's deadline has elapsed.
    TierDeadlineExpired = 41,
    /// Tier 1 cannot resolve this dispute without human review.
    Tier1RequiresReview = 42,
    /// The dispute is already resolved.
    DisputeAlreadyResolved = 43,
    /// The dispute cannot be escalated from its current tier.
    DisputeNotEscalatable = 44,
    /// No amendment exists under the supplied id.
    AmendmentNotFound = 45,
    /// The amendment has already been executed.
    AmendmentAlreadyExecuted = 46,
    /// The amendment's execution window has elapsed.
    AmendmentExpired = 47,
    /// The amendment was superseded by a newer proposal.
    AmendmentSuperseded = 48,
    /// Both grant parties have not approved the amendment.
    AmendmentNotApproved = 49,
    /// This party already approved the amendment.
    AlreadyApprovedByParty = 50,
    /// Caller is not the grant's sponsor or institution.
    NotGrantParty = 51,
    /// The supplied deadline is in the past.
    InvalidExpiry = 52,
    /// The grant's deadline has elapsed.
    GrantExpired = 53,
    /// The signer set is empty, duplicated, or too large.
    InvalidSignerSet = 54,
    /// A tier timeout was zero or the automatic amount was negative.
    InvalidTierConfig = 55,
    /// No dispute record exists for the term.
    DisputeNotFound = 56,
    /// The amendment was cancelled by a grant party.
    AmendmentCancelled = 57,
}
