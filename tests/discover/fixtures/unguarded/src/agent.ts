import { ChatOpenAI } from '@langchain/openai';
import { StateGraph } from '@langchain/langgraph';
import { Agent, Crew } from 'crewai';
import OpenAI from 'openai';

const model = new ChatOpenAI({ model: 'gpt-4o-mini' });
const graph = new StateGraph({ channels: {} });
const researcher = new Agent({ role: 'researcher' });
const crew = new Crew({ agents: [researcher] });
const client = new OpenAI();

export const tools = [
  {
    name: 'readDatabase',
    invoke: async () => 'record',
  },
  {
    name: 'fetchUrl',
    invoke: async () => 'page',
  },
  {
    name: 'sendEmail',
    invoke: async () => 'sent',
  },
];

void model;
void graph;
void crew;
void client;
