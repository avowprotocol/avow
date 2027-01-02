import { createReceipt, createWitnessedReceipt as sdkWitnessed, type Evidence, type Outcome, type ReceiptInput, type Signer } from '@avowprotocol/sdk';

/**
 * Witnessed receipts (AP-0002 §3): signed by the gateway, in the gateway's own log, about `subject` (the agent).
 * They prove the gateway saw the action, not that the agent signed anything.
 *
 * This is the one place that builds them: with a subject it uses the SDK's createWitnessedReceipt (which also
 * checks log == gateway ID and subject != gateway); receipts about the gateway's own acts use createReceipt.
 */
export interface WitnessedReceiptInput {
  /** The gateway's log (= the gateway's Avow ID). */
  log: string;
  /** The agent the receipt is about. Absent for receipts about the gateway's own acts (e.g. a gateway-wide opt-out). */
  subject?: string;
  action: string;
  outcome: Outcome;
  intent?: string;
  grant?: string;
  evidence?: Evidence[];
  detail?: Record<string, unknown>;
  display?: string;
}

export async function createWitnessedReceipt(input: WitnessedReceiptInput, gateway: Signer, previous?: string): Promise<string> {
  const payload = {
    log: input.log,
    ...(input.subject ? { subject: input.subject } : {}),
    action: input.action,
    outcome: input.outcome,
    ...(input.intent ? { intent: input.intent } : {}),
    ...(input.grant ? { grant: input.grant } : {}),
    ...(input.evidence?.length ? { evidence: input.evidence } : {}),
    ...(input.detail ? { detail: input.detail } : {}),
    ...(input.display ? { display: input.display } : {}),
  } as ReceiptInput;
  return input.subject
    ? sdkWitnessed(payload as ReceiptInput & { subject: string }, gateway, previous)
    : createReceipt(payload, gateway, previous);
}
