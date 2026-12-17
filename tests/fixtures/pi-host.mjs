import { readFileSync } from 'node:fs';
import { join } from 'node:path';

// The in-process provider test supplies its own agent directory and uses an
// environment API key. Pi supplies these exports when loading a real extension.
export function getAgentDir() {
  const directory = process.env.PI_CODING_AGENT_DIR;
  if (!directory) throw new Error('The test must configure PI_CODING_AGENT_DIR');
  return directory;
}

export function readStoredCredential(providerId) {
  try {
    const auth = JSON.parse(readFileSync(join(getAgentDir(), 'auth.json'), 'utf8'));
    return auth?.[providerId];
  } catch {
    return undefined;
  }
}
