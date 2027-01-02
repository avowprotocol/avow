export * from './constants.js';
export * from './types.js';
export { AvowError, isAvowError, type AvowErrorCode } from './errors.js';
export { hash, isHash, hashRef } from './hash.js';
export { parseAvowId, isAvowId, formatAvowId, type AvowId, type AvowIdKind } from './ids.js';
export { generateKeyPair, publicJwkOf, thumbprint, findKey } from './keys.js';
export { decode } from './decode.js';
export {
  signObject,
  createCard,
  createIntent,
  createGrant,
  createEnvelope,
  createReceipt,
  type EnvelopeInput,
  type ReceiptInput,
} from './sign.js';
export { verify, tryVerify, type VerifyOptions, type RevocationChecker } from './verify.js';
export { validatePayload } from './validate.js';
export { isValidScope, scopeCovers, scopeAllowed, scopesNotCovered } from './scopes.js';
export { withinHours, limitsWidening, mergeLimits, countriesOf, contactAllowed } from './limits.js';
export { canonicalJson, toolDescriptionHash, checkTool, type ToolDescription, type CheckToolResult } from './tools.js';
export { callingCodeCountries } from './countries.js';
export { verifyGrantChain, assertGrantChain, type GrantChainOptions, type GrantChainResult } from './grants.js';
export { verifyReceiptChain, type ReceiptChainOptions, type ReceiptChainResult } from './receipts.js';
export { memoryReplayStore, type ReplayStore } from './replay.js';
export {
  wellKnownResolver,
  staticResolver,
  cardKeyResolver,
  chainResolvers,
  wellKnownCardResolver,
  wellKnownRevocations,
  wellKnownJwksUrl,
  wellKnownCardUrl,
  isFetchableDomain,
  type CardResolver,
  type WellKnownOptions,
} from './resolvers.js';
export { checkAction, statusFor, type CheckActionInput, type CheckActionResult } from './check.js';
// Transaction-bound approvals and maker-checker rules (proposal AP-0005, draft).
export {
  partyHash,
  transactionHash,
  txnDiff,
  compareAmounts,
  numberToDecimal,
  approvalAssurance,
  createApproval,
  checkTransaction,
  createTransactionReceipt,
  type ApprovalInput,
  type ApproverInfo,
  type CheckTransactionOptions,
  type CheckTransactionResult,
  type TransactionReceiptOptions,
} from './banking.js';
export { validateTransaction, validateApprovalRules, DECIMAL_PATTERN } from './validate.js';
export {
  trustLabel,
  statusLabel,
  STATUS_TEXT,
  createWitnessedReceipt,
  verifyWitnessedReceipt,
  type TrustLabel,
  type StatusLabel,
  type StatusInput,
  type WitnessedReceiptInput,
  type WitnessedReceiptOptions,
  type WitnessedReceiptResult,
} from './gateway.js';
export {
  HEADER,
  avowHeaders,
  readAvowHeaders,
  verifyHttpRequest,
  type HeadersLike,
  type VerifyHttpRequestInput,
} from './http.js';
export {
  A2A_EXTENSION_URI,
  a2aAgentExtension,
  withA2aExtension,
  findA2aExtension,
  a2aMessageBody,
  a2aMessageBodyHash,
  attachToA2aMessage,
  attachA2aReceipt,
  readA2aPayload,
  checkA2aMessage,
  type A2aAgentExtension,
  type AvowA2aParams,
  type AvowA2aPayload,
  type WithAvow,
} from './a2a.js';
export {
  ActionGuard,
  ActionBlocked,
  GuardSetupError,
  GuardDecision,
  ReceiptLog,
  actionScope,
  describeAction,
  denyAllApprover,
  type ActionGuardOptions,
  type Approval,
  type Approver,
  type Authorization,
  type CompleteOptions,
  type DecisionOutcome,
  type GuardAction,
  type GuardEvent,
  type GuardEventHandler,
  type ReceiptLogOptions,
} from './guard.js';
export {
  KNOWN_AMR,
  VOICE_PASSKEY_DEFAULT_PATHS,
  VoicePasskeyClient,
  VoicePasskeyError,
  computeAssurance,
  validateVoicePasskeyProof,
  type CallerInput,
  type EnrolInput,
  type EnrolResult,
  type RevokeResult,
  type StatusResult,
  type ValidateProofOptions,
  type VerifyInput,
  type VerifyResult,
  type VoicePasskeyAmr,
  type VoicePasskeyAssurance,
  type VoicePasskeyClientOptions,
  type VoicePasskeyPaths,
  type VoicePasskeyProof,
} from './voice-passkey.js';
