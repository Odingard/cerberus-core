import { guardLangChain } from '@cerberus-ai/core';
import { ChatOpenAI } from '@langchain/openai';

const model = new ChatOpenAI({ model: 'gpt-4o-mini' });

const tools = [
  {
    name: 'readDatabase',
    invoke: async () => 'record',
  },
  {
    name: 'sendEmail',
    invoke: async () => 'sent',
  },
];

export const secured = guardLangChain(tools, {
  cerberus: { alertMode: 'interrupt' },
  outboundTools: ['sendEmail'],
});

void model;
