import type {
  IDataObject,
  IExecuteFunctions,
  INodeExecutionData,
  INodeType,
  INodeTypeDescription,
  NodeConnectionType,
} from 'n8n-workflow';
import {
  checkAction,
  checkTool,
  createCard,
  createEnvelope,
  createGrant,
  createIntent,
  createReceipt,
  decode,
  memoryReplayStore,
  toolDescriptionHash,
  tryVerify,
  wellKnownResolver,
  wellKnownRevocations,
  type CardPayload,
  type Signer,
} from '@avowprotocol/sdk';

type JsonRecord = Record<string, unknown>;

function parseJsonObject(raw: unknown, fieldName: string): JsonRecord {
  if (raw && typeof raw === 'object' && !Array.isArray(raw)) return raw as JsonRecord;
  if (typeof raw !== 'string' || !raw.trim()) {
    throw new Error(`${fieldName} must be a JSON object`);
  }
  const parsed = JSON.parse(raw) as unknown;
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`${fieldName} must be a JSON object`);
  }
  return parsed as JsonRecord;
}

function parseJsonStringArray(raw: unknown, fieldName: string): string[] {
  if (Array.isArray(raw)) return raw.map((x) => String(x));
  if (typeof raw === 'string') {
    const trimmed = raw.trim();
    if (trimmed.startsWith('[')) {
      const parsed = JSON.parse(trimmed) as unknown;
      if (Array.isArray(parsed)) return parsed.map((x) => String(x));
    }
    return trimmed.split(',').map((s) => s.trim()).filter(Boolean);
  }
  throw new Error(`${fieldName} must be a JSON array or comma-separated list of JWS strings`);
}

function buildSigner(creds: IDataObject): Signer {
  const iss = typeof creds.signerIss === 'string' ? creds.signerIss.trim() : '';
  const rawJwk = typeof creds.privateJwk === 'string' ? creds.privateJwk.trim() : '';
  if (!iss) throw new Error('Signer Avow ID is required in Avow API credentials');
  if (!rawJwk) throw new Error('Private Ed25519 JWK is required in Avow API credentials');
  const privateJwk = parseJsonObject(rawJwk, 'Private Ed25519 JWK');
  const kid =
    (typeof creds.signerKid === 'string' && creds.signerKid.trim()) ||
    (typeof privateJwk.kid === 'string' && privateJwk.kid.trim()) ||
    '';
  if (!kid) throw new Error('Key ID (kid) is required in Avow API credentials or inside the JWK');
  return { iss, kid, privateJwk };
}

export class Avow implements INodeType {
  description: INodeTypeDescription = {
    displayName: 'Avow',
    name: 'avow',
    icon: 'file:avow.svg',
    group: ['transform'],
    version: 1,
    subtitle: '={{$parameter["resource"] + ": " + $parameter["operation"]}}',
    description: 'Verify AI agent calls, look up 6-digit verify codes, sign Avow objects, and check MCP tools',
    defaults: { name: 'Avow' },
    inputs: ['main' as NodeConnectionType],
    outputs: ['main' as NodeConnectionType],
    credentials: [{ name: 'avowApi', required: false }],
    properties: [
      {
        displayName: 'Resource',
        name: 'resource',
        type: 'options',
        noDataExpression: true,
        default: 'verifyCode',
        options: [
          { name: 'Verify Code', value: 'verifyCode' },
          { name: 'Agent', value: 'agent' },
          { name: 'Intent', value: 'intent' },
          { name: 'Object (JWS)', value: 'object' },
          { name: 'MCP Tool', value: 'tool' },
        ],
      },
      // ---- Operations ----------------------------------------------------------------
      {
        displayName: 'Operation',
        name: 'operation',
        type: 'options',
        noDataExpression: true,
        displayOptions: { show: { resource: ['verifyCode'] } },
        default: 'lookup',
        options: [
          { name: 'Lookup 6-Digit Code', value: 'lookup', action: 'Look up a 6-digit verify code' },
        ],
      },
      {
        displayName: 'Operation',
        name: 'operation',
        type: 'options',
        noDataExpression: true,
        displayOptions: { show: { resource: ['agent'] } },
        default: 'search',
        options: [
          { name: 'Search Agents', value: 'search', action: 'Search registered agents by domain or phone number' },
          { name: 'Get Agent Card', value: 'getCard', action: 'Fetch a registered agent card by Avow ID' },
        ],
      },
      {
        displayName: 'Operation',
        name: 'operation',
        type: 'options',
        noDataExpression: true,
        displayOptions: { show: { resource: ['intent'] } },
        default: 'createAndRegister',
        options: [
          {
            name: 'Create & Get 6-Digit Code',
            value: 'createAndRegister',
            action: 'Sign an Intent and register it to get a 6-digit verify code',
          },
          { name: 'Sign Intent Only', value: 'signOnly', action: 'Sign an Intent JWS locally' },
        ],
      },
      {
        displayName: 'Operation',
        name: 'operation',
        type: 'options',
        noDataExpression: true,
        displayOptions: { show: { resource: ['object'] } },
        default: 'verify',
        options: [
          { name: 'Verify JWS', value: 'verify', action: 'Verify any signed Avow JWS object' },
          { name: 'Check Action', value: 'checkAction', action: 'Verify an Envelope, Intent, Grant chain and Card together' },
          { name: 'Decode JWS (Unverified)', value: 'decode', action: 'Decode header and payload without verifying signature' },
          { name: 'Sign Agent Card', value: 'signCard', action: 'Sign an Agent Card JWS' },
          { name: 'Sign Grant', value: 'signGrant', action: 'Sign a Grant JWS' },
          { name: 'Sign Envelope', value: 'signEnvelope', action: 'Sign an Envelope JWS' },
          { name: 'Sign Receipt', value: 'signReceipt', action: 'Sign a Receipt JWS' },
        ],
      },
      {
        displayName: 'Operation',
        name: 'operation',
        type: 'options',
        noDataExpression: true,
        displayOptions: { show: { resource: ['tool'] } },
        default: 'checkTool',
        options: [
          { name: 'Check MCP Tool', value: 'checkTool', action: 'Verify an MCP tool against a signed Agent Card' },
          { name: 'Hash MCP Tool', value: 'hashTool', action: 'Compute the Avow hash of an MCP tool description' },
        ],
      },
      // ---- Fields --------------------------------------------------------------------
      {
        displayName: '6-Digit Verify Code',
        name: 'code',
        type: 'string',
        required: true,
        default: '',
        placeholder: '429 774',
        displayOptions: { show: { resource: ['verifyCode'], operation: ['lookup'] } },
      },
      {
        displayName: 'Domain',
        name: 'domain',
        type: 'string',
        default: '',
        placeholder: 'example.com',
        displayOptions: { show: { resource: ['agent'], operation: ['search'] } },
      },
      {
        displayName: 'Phone Number (E.164)',
        name: 'number',
        type: 'string',
        default: '',
        placeholder: '+447700900123',
        displayOptions: { show: { resource: ['agent'], operation: ['search'] } },
      },
      {
        displayName: 'Agent Avow ID',
        name: 'agentId',
        type: 'string',
        required: true,
        default: '',
        placeholder: 'avow:example.com:agent:frontdesk',
        displayOptions: { show: { resource: ['agent'], operation: ['getCard'] } },
      },
      {
        displayName: 'JWS Token',
        name: 'jws',
        type: 'string',
        required: true,
        default: '',
        displayOptions: { show: { resource: ['object'], operation: ['verify', 'decode'] } },
      },
      {
        displayName: 'Expected Type',
        name: 'expectTyp',
        type: 'options',
        default: '',
        displayOptions: { show: { resource: ['object'], operation: ['verify'] } },
        options: [
          { name: 'Any Avow Type', value: '' },
          { name: 'Agent Card (avow-card+jwt)', value: 'avow-card+jwt' },
          { name: 'Intent (avow-intent+jwt)', value: 'avow-intent+jwt' },
          { name: 'Grant (avow-grant+jwt)', value: 'avow-grant+jwt' },
          { name: 'Envelope (avow-env+jwt)', value: 'avow-env+jwt' },
          { name: 'Receipt (avow-receipt+jwt)', value: 'avow-receipt+jwt' },
        ],
      },
      {
        displayName: 'Payload JSON',
        name: 'payloadJson',
        type: 'json',
        required: true,
        default: '{}',
        displayOptions: {
          show: {
            resource: ['intent', 'object'],
            operation: ['createAndRegister', 'signOnly', 'signCard', 'signGrant', 'signEnvelope', 'signReceipt'],
          },
        },
        description: 'Payload object for the Avow token (v, iss, iat, jti are filled automatically)',
      },
      {
        displayName: 'Previous Receipt JWS (Optional)',
        name: 'prevReceipt',
        type: 'string',
        default: '',
        displayOptions: { show: { resource: ['object'], operation: ['signReceipt'] } },
      },
      {
        displayName: 'Envelope JWS',
        name: 'envelopeJws',
        type: 'string',
        required: true,
        default: '',
        displayOptions: { show: { resource: ['object'], operation: ['checkAction'] } },
      },
      {
        displayName: 'Intent JWS',
        name: 'intentJws',
        type: 'string',
        required: true,
        default: '',
        displayOptions: { show: { resource: ['object'], operation: ['checkAction'] } },
      },
      {
        displayName: 'Grant JWS Chain (JSON array or comma-separated)',
        name: 'grantsInput',
        type: 'string',
        required: true,
        default: '[]',
        displayOptions: { show: { resource: ['object'], operation: ['checkAction'] } },
      },
      {
        displayName: 'Agent Card JWS',
        name: 'cardJws',
        type: 'string',
        required: true,
        default: '',
        displayOptions: {
          show: {
            resource: ['object', 'tool'],
            operation: ['checkAction', 'checkTool'],
          },
        },
      },
      {
        displayName: 'Body',
        name: 'body',
        type: 'string',
        default: '',
        displayOptions: { show: { resource: ['object'], operation: ['checkAction'] } },
      },
      {
        displayName: 'Audience (Optional)',
        name: 'audience',
        type: 'string',
        default: '',
        displayOptions: { show: { resource: ['object'], operation: ['checkAction'] } },
      },
      {
        displayName: 'MCP Tool JSON',
        name: 'toolJson',
        type: 'json',
        required: true,
        default: '{"name":"","description":"","inputSchema":{}}',
        displayOptions: { show: { resource: ['tool'], operation: ['checkTool', 'hashTool'] } },
      },
      {
        displayName: 'MCP Server URL / Avow ID (Optional)',
        name: 'server',
        type: 'string',
        default: '',
        displayOptions: { show: { resource: ['tool'], operation: ['checkTool'] } },
      },
    ],
  };

  async execute(this: IExecuteFunctions): Promise<INodeExecutionData[][]> {
    const items = this.getInputData();
    const out: INodeExecutionData[] = [];

    let creds: IDataObject = {};
    try {
      creds = await this.getCredentials('avowApi');
    } catch {
      creds = { registryUrl: 'https://avowprotocol.dev' };
    }
    const registryUrl = (typeof creds.registryUrl === 'string' && creds.registryUrl.trim()
      ? creds.registryUrl.trim()
      : 'https://avowprotocol.dev'
    ).replace(/\/+$/, '');

    const resolveKey = wellKnownResolver();
    const isRevoked = wellKnownRevocations();
    const seen = memoryReplayStore();

    for (let i = 0; i < items.length; i++) {
      try {
        const resource = this.getNodeParameter('resource', i) as string;
        const operation = this.getNodeParameter('operation', i) as string;
        let result: IDataObject;

        if (resource === 'verifyCode' && operation === 'lookup') {
          const rawCode = this.getNodeParameter('code', i) as string;
          const digits = rawCode.replace(/\D/g, '');
          if (!/^\d{6}$/.test(digits)) throw new Error('Verify code must be exactly 6 digits');
          result = (await this.helpers.httpRequest({
            method: 'GET',
            url: `${registryUrl}/api/v1/verify/code/${digits}`,
            json: true,
          })) as IDataObject;
        } else if (resource === 'agent' && operation === 'search') {
          const domain = (this.getNodeParameter('domain', i) as string).trim().toLowerCase();
          const number = (this.getNodeParameter('number', i) as string).replace(/[\s()-]/g, '');
          if (!domain && !number) throw new Error('Provide either a domain or a phone number');
          const qs = new URLSearchParams();
          if (domain) qs.set('domain', domain);
          if (number) qs.set('number', number);
          result = (await this.helpers.httpRequest({
            method: 'GET',
            url: `${registryUrl}/api/v1/agents?${qs.toString()}`,
            json: true,
          })) as IDataObject;
        } else if (resource === 'agent' && operation === 'getCard') {
          const agentId = (this.getNodeParameter('agentId', i) as string).trim();
          if (!agentId) throw new Error('Agent Avow ID is required');
          result = (await this.helpers.httpRequest({
            method: 'GET',
            url: `${registryUrl}/api/v1/cards/${encodeURIComponent(agentId)}`,
            json: true,
          })) as IDataObject;
        } else if (resource === 'intent') {
          const signer = buildSigner(creds);
          const payload = parseJsonObject(this.getNodeParameter('payloadJson', i), 'Payload JSON');
          const jws = await createIntent(payload as never, signer);
          if (operation === 'createAndRegister') {
            const reg = (await this.helpers.httpRequest({
              method: 'POST',
              url: `${registryUrl}/api/v1/intents`,
              body: { jws },
              json: true,
            })) as IDataObject;
            result = { ...reg, jws };
          } else {
            result = { jws };
          }
        } else if (resource === 'object') {
          if (operation === 'decode') {
            const jws = (this.getNodeParameter('jws', i) as string).trim();
            result = { verified: false, ...decode(jws) } as unknown as IDataObject;
          } else if (operation === 'verify') {
            const jws = (this.getNodeParameter('jws', i) as string).trim();
            const expectTyp = (this.getNodeParameter('expectTyp', i) as string).trim();
            const v = await tryVerify(jws, {
              resolveKey,
              isRevoked,
              ...(expectTyp ? { expectTyp } : {}),
            });
            result = v as unknown as IDataObject;
          } else if (operation === 'checkAction') {
            const envelope = (this.getNodeParameter('envelopeJws', i) as string).trim();
            const intent = (this.getNodeParameter('intentJws', i) as string).trim();
            const grants = parseJsonStringArray(this.getNodeParameter('grantsInput', i), 'Grant JWS Chain');
            const card = (this.getNodeParameter('cardJws', i) as string).trim();
            const body = this.getNodeParameter('body', i) as string;
            const audience = (this.getNodeParameter('audience', i) as string).trim();
            const checked = await checkAction({
              envelope,
              intent,
              grants,
              card,
              body,
              resolveKey,
              isRevoked,
              seen,
              ...(audience ? { audience } : {}),
            });
            result = checked as unknown as IDataObject;
          } else {
            const signer = buildSigner(creds);
            const payload = parseJsonObject(this.getNodeParameter('payloadJson', i), 'Payload JSON');
            let jws: string;
            if (operation === 'signCard') jws = await createCard(payload as never, signer);
            else if (operation === 'signGrant') jws = await createGrant(payload as never, signer);
            else if (operation === 'signEnvelope') jws = await createEnvelope(payload as never, signer);
            else if (operation === 'signReceipt') {
              const prev = (this.getNodeParameter('prevReceipt', i) as string).trim();
              jws = await createReceipt(payload as never, signer, prev || undefined);
            } else {
              throw new Error(`Unsupported object operation: ${operation}`);
            }
            result = { jws };
          }
        } else if (resource === 'tool') {
          const tool = parseJsonObject(this.getNodeParameter('toolJson', i), 'MCP Tool JSON') as {
            name: string;
            description?: string;
            inputSchema?: unknown;
          };
          if (operation === 'hashTool') {
            result = { name: tool.name, hash: await toolDescriptionHash(tool) };
          } else if (operation === 'checkTool') {
            const cardJws = (this.getNodeParameter('cardJws', i) as string).trim();
            const server = (this.getNodeParameter('server', i) as string).trim();
            const verifiedCard = await tryVerify(cardJws, {
              resolveKey,
              isRevoked,
              expectTyp: 'avow-card+jwt',
            });
            if (!verifiedCard.ok) {
              result = { ok: false, code: verifiedCard.code, reason: `agent card: ${verifiedCard.reason}` };
            } else {
              result = (await checkTool(
                verifiedCard.payload as CardPayload,
                tool,
                server ? { server } : {},
              )) as unknown as IDataObject;
            }
          } else {
            throw new Error(`Unsupported tool operation: ${operation}`);
          }
        } else {
          throw new Error(`Unsupported resource/operation: ${resource}/${operation}`);
        }

        out.push({ json: result, pairedItem: { item: i } });
      } catch (err) {
        if (this.continueOnFail()) {
          out.push({
            json: { error: (err as Error).message },
            pairedItem: { item: i },
          });
          continue;
        }
        throw Object.assign(new Error((err as Error).message), {
          name: 'NodeOperationError',
          node: this.getNode(),
          context: { itemIndex: i },
          cause: err,
        });
      }
    }

    return [out];
  }
}
