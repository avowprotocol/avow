import type { ICredentialTestRequest, ICredentialType, INodeProperties } from 'n8n-workflow';

export class AvowApi implements ICredentialType {
  name = 'avowApi';
  displayName = 'Avow API';
  documentationUrl = 'https://avowprotocol.dev/docs/';

  properties: INodeProperties[] = [
    {
      displayName: 'Registry URL',
      name: 'registryUrl',
      type: 'string',
      default: 'https://avowprotocol.dev',
      required: true,
      description: 'Base URL of the Avow registry (e.g. https://avowprotocol.dev or http://localhost:8787)',
    },
    {
      displayName: 'Signer Avow ID',
      name: 'signerIss',
      type: 'string',
      default: '',
      placeholder: 'avow:example.com:agent:frontdesk',
      description: 'Avow ID of the signing agent or operator (required only for signing operations)',
    },
    {
      displayName: 'Key ID (kid)',
      name: 'signerKid',
      type: 'string',
      default: '',
      description: 'Key ID matching the private Ed25519 JWK (optional if included as "kid" inside the JWK JSON)',
    },
    {
      displayName: 'Private Ed25519 JWK (JSON)',
      name: 'privateJwk',
      type: 'string',
      typeOptions: { password: true },
      default: '',
      description: 'Private Ed25519 JWK JSON string (required only for signing operations)',
    },
  ];

  test: ICredentialTestRequest = {
    request: {
      baseURL: '={{$credentials.registryUrl.replace(/\\/+$/, "")}}',
      url: '/health',
      method: 'GET',
    },
  };
}
