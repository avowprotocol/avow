#!/usr/bin/env node
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { createAvowMcpServer } from './server.js';

const server = createAvowMcpServer({ registryUrl: process.env.AVOW_REGISTRY_URL });
await server.connect(new StdioServerTransport());
