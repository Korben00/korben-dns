import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

test('NSIS commands fit the 1024-character buffer with room for path expansion', () => {
  const hooks = readFileSync(new URL('../packaging/windows-hooks.nsh', import.meta.url), 'utf8');
  const commands = hooks.split(/\r?\n/).filter(line => line.includes('nsExec::'));
  assert.ok(commands.length > 0);
  for (const command of commands) {
    const expanded = command.replace(/\$(SYSDIR|PLUGINSDIR|INSTDIR)/g, 'x'.repeat(260));
    assert.ok(expanded.length < 1024, `Move oversized command into a script: ${command}`);
  }
});
