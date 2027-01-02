import { guard } from '@cerberus-ai/core';

const executors = {
  readDatabase: async () => 'record',
  fetchUrl: async () => 'page',
  sendEmail: async () => 'sent',
};

export const secured = guard(executors, { alertMode: 'interrupt' }, ['sendEmail']);
