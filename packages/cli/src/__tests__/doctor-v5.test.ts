import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { describe, it, expect } from 'vitest';
import {
  compareSemver,
  evaluateNode2ShellRisk,
  evaluateBunBrotliRisk,
  evaluatePythonBrotliRisk,
  evaluatePythonPipEmudhraRisk,
  evaluateOpenSshMuslRisk,
  evaluateBetterAuthVersionRisk,
  evaluateBetterAuthLockfileRisk,
} from '../commands/doctor-v5.js';

describe('doctor-v5 evaluators (CVE-2026-111497)', () => {
  describe('evaluateNode2ShellRisk', () => {
    it('flags vulnerable Node.js versions (< 22, 22 < 22.23.5, 23, 24 < 24.22.3, 25, 26 < 26.13.1)', () => {
      const vulnerableVersions = [
        '18.20.0',
        '20.18.0',
        '21.7.0',
        '22.20.0',
        '22.23.4',
        '23.0.0',
        '23.6.0',
        '24.20.0',
        '24.22.2',
        '25.0.0',
        '26.10.0',
        '26.13.0',
      ];

      for (const ver of vulnerableVersions) {
        const result = evaluateNode2ShellRisk(ver);
        expect(result.vulnerable, `Node v${ver} should be vulnerable`).toBe(true);
        expect(result.detail).toContain('CVE-2026-111497');
      }
    });

    it('clears patched Node.js versions (>= 22.23.5, >= 24.22.3, >= 26.13.1)', () => {
      const patchedVersions = [
        '22.23.5',
        'v22.23.5',
        '24.22.3',
        '24.23.0',
        '26.13.1',
        '26.14.0',
      ];

      for (const ver of patchedVersions) {
        const result = evaluateNode2ShellRisk(ver);
        expect(result.vulnerable, `Node v${ver} should be patched`).toBe(false);
        expect(result.detail).toContain('patched against Node2Shell');
      }
    });
  });

  describe('evaluateBunBrotliRisk', () => {
    it('flags vulnerable Bun versions (< 1.4.4)', () => {
      const vulnerableVersions = ['1.0.0', '1.4.0', '1.4.3', 'v1.4.3'];

      for (const ver of vulnerableVersions) {
        const result = evaluateBunBrotliRisk(ver);
        expect(result.vulnerable, `Bun v${ver} should be vulnerable`).toBe(true);
        expect(result.detail).toContain('CVE-2026-111497');
      }
    });

    it('clears patched Bun versions (>= 1.4.4)', () => {
      const patchedVersions = ['1.4.4', '1.4.5', '1.5.0', 'v1.4.4'];

      for (const ver of patchedVersions) {
        const result = evaluateBunBrotliRisk(ver);
        expect(result.vulnerable, `Bun v${ver} should be patched`).toBe(false);
        expect(result.detail).toContain('patched against CVE-2026-111497');
      }
    });
  });

  describe('evaluatePythonBrotliRisk', () => {
    it('detects vulnerable brotli and brotlicffi (< 1.2.1) in JSON array string', () => {
      const pipJson = JSON.stringify([
        { name: 'brotli', version: '1.1.0' },
        { name: 'requests', version: '2.31.0' },
      ]);

      const result = evaluatePythonBrotliRisk(pipJson);
      expect(result.vulnerable).toBe(true);
      expect(result.packages).toEqual([
        { name: 'brotli', version: '1.1.0', vulnerable: true },
      ]);
    });

    it('detects vulnerable brotlicffi (< 1.2.1) in JSON array string', () => {
      const pipJson = JSON.stringify([
        { name: 'brotlicffi', version: '1.0.9.2' },
      ]);

      const result = evaluatePythonBrotliRisk(pipJson);
      expect(result.vulnerable).toBe(true);
      expect(result.packages).toEqual([
        { name: 'brotlicffi', version: '1.0.9.2', vulnerable: true },
      ]);
    });

    it('clears patched brotli and brotlicffi (>= 1.2.1) in JSON array', () => {
      const pipJson = JSON.stringify([
        { name: 'brotli', version: '1.2.1' },
        { name: 'brotlicffi', version: '1.3.0' },
      ]);

      const result = evaluatePythonBrotliRisk(pipJson);
      expect(result.vulnerable).toBe(false);
      expect(result.packages.every((p) => !p.vulnerable)).toBe(true);
    });

    it('parses raw pip list plain-text output', () => {
      const textOutput = `
Package    Version
---------- -------
brotli     1.1.0
requests   2.31.0
      `;

      const result = evaluatePythonBrotliRisk(textOutput);
      expect(result.vulnerable).toBe(true);
      expect(result.packages[0]).toEqual({
        name: 'brotli',
        version: '1.1.0',
        vulnerable: true,
      });
    });

    it('accepts array of objects or key-value map', () => {
      const fromArray = evaluatePythonBrotliRisk([{ name: 'brotli', version: '1.0.0' }]);
      expect(fromArray.vulnerable).toBe(true);

      const fromMap = evaluatePythonBrotliRisk({ brotli: '1.2.1', brotlicffi: '1.2.1' });
      expect(fromMap.vulnerable).toBe(false);
    });

    it('returns not vulnerable when no brotli packages are installed', () => {
      const emptyResult = evaluatePythonBrotliRisk('[]');
      expect(emptyResult.vulnerable).toBe(false);
      expect(emptyResult.packages).toHaveLength(0);
    });
  });

  describe('evaluateBetterAuthLockfileRisk (CVE-2026-134313)', () => {
    it('flags vulnerable better-auth versions (< 1.7.16 and < 1.8.0-beta.5) and clears patched releases', () => {
      expect(evaluateBetterAuthVersionRisk('1.7.15').vulnerable).toBe(true);
      expect(evaluateBetterAuthVersionRisk('1.8.0-beta.4').vulnerable).toBe(true);
      expect(evaluateBetterAuthVersionRisk('1.7.16').vulnerable).toBe(false);
      expect(evaluateBetterAuthVersionRisk('1.8.0-beta.5').vulnerable).toBe(false);
      expect(evaluateBetterAuthVersionRisk('1.8.0').vulnerable).toBe(false);
    });

    it('detects better-auth version from local package-lock.json and pnpm-lock.yaml without network access', () => {
      const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sm-ba-test-'));
      try {
        expect(evaluateBetterAuthLockfileRisk(tmpDir)).toBeNull();

        fs.writeFileSync(
          path.join(tmpDir, 'package-lock.json'),
          JSON.stringify({ packages: { 'node_modules/better-auth': { version: '1.7.15' } } })
        );
        const npmRes = evaluateBetterAuthLockfileRisk(tmpDir);
        expect(npmRes?.vulnerable).toBe(true);
        expect(npmRes?.detail).toContain('CVE-2026-134313');

        fs.unlinkSync(path.join(tmpDir, 'package-lock.json'));
        fs.writeFileSync(path.join(tmpDir, 'pnpm-lock.yaml'), "packages:\n  'foo-better-auth@1.0.0':\n    resolution: {}\n");
        expect(evaluateBetterAuthLockfileRisk(tmpDir)).toBeNull();

        fs.writeFileSync(path.join(tmpDir, 'pnpm-lock.yaml'), "packages:\n  'better-auth@1.7.16':\n    resolution: {}\n");
        const pnpmRes = evaluateBetterAuthLockfileRisk(tmpDir);
        expect(pnpmRes?.vulnerable).toBe(false);

        fs.unlinkSync(path.join(tmpDir, 'pnpm-lock.yaml'));
        fs.writeFileSync(path.join(tmpDir, 'yarn.lock'), '"better-auth@npm:^1.7.0":\n  version: 1.7.15\n');
        const yarnBerryRes = evaluateBetterAuthLockfileRisk(tmpDir);
        expect(yarnBerryRes?.vulnerable).toBe(true);
      } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
      }
    });
  });

  describe('evaluatePythonPipEmudhraRisk (CVE-2026-133949)', () => {
    it('flags pip < 26.2.2 and certifi < 2026.10.19 and clears patched versions', () => {
      const vulnJson = JSON.stringify([
        { name: 'pip', version: '26.2.1' },
        { name: 'certifi', version: '2026.07.01' },
        { name: 'pip-audit', version: '2.7.0' },
      ]);
      const vulnRes = evaluatePythonPipEmudhraRisk(vulnJson);
      expect(vulnRes.vulnerable).toBe(true);
      expect(vulnRes.detail).toContain('CVE-2026-133949');
      expect(vulnRes.packages).toEqual([
        { name: 'pip', version: '26.2.1', vulnerable: true },
        { name: 'certifi', version: '2026.07.01', vulnerable: true },
      ]);

      const patchedRes = evaluatePythonPipEmudhraRisk({ pip: '26.2.2', certifi: '2026.10.19' });
      expect(patchedRes.vulnerable).toBe(false);
      expect(patchedRes.packages.every((p) => !p.vulnerable)).toBe(true);

      expect(evaluatePythonPipEmudhraRisk({ pip: '26.2.2rc1' }).vulnerable).toBe(true);
      expect(evaluatePythonPipEmudhraRisk({ pip: '26.2.2-rc.1' }).vulnerable).toBe(true);
      expect(evaluatePythonPipEmudhraRisk({ pip: '26.2.2-rc.1+ubuntu' }).vulnerable).toBe(true);
      expect(evaluatePythonPipEmudhraRisk({ pip: '26.2.2.dev0' }).vulnerable).toBe(true);
      expect(compareSemver('26.2-rc.1', '26.2')).toBe(-1);
      expect(compareSemver('26.2-rc.1', '26.2.0')).toBe(-1);
      expect(compareSemver('26.2.2-rc.1', '26.2.2')).toBe(-1);
      expect(compareSemver('26.2.2-rc.1+ubuntu', '26.2.2')).toBe(-1);
      expect(compareSemver('26.2.2-alpha.1.2', '26.2.2')).toBe(-1);
      expect(compareSemver('26.2.2-rc.1', '26.2.2-rc.2')).toBe(-1);
      expect(compareSemver('10.6.0-beta.2', '10.6.0')).toBe(-1);
    });

    it('parses plain-text pip list linearly without ReDoS or matching pip-audit', () => {
      const text = `
Package    Version
---------- ---------
pip-audit  2.7.0
pip        26.2.0
requests   2.32.3
      `;
      const res = evaluatePythonPipEmudhraRisk(text);
      expect(res.vulnerable).toBe(true);
      expect(res.packages).toEqual([{ name: 'pip', version: '26.2.0', vulnerable: true }]);

      const t0 = Date.now();
      const pathological = `pip${' '.repeat(2000)}X`;
      expect(evaluatePythonPipEmudhraRisk(pathological).packages).toHaveLength(0);
      expect(Date.now() - t0).toBeLessThan(100);

      expect(evaluatePythonPipEmudhraRisk('[]').packages).toHaveLength(0);
    });
  });

  describe('evaluateOpenSshMuslRisk (CVE-2026-123158)', () => {
    it('flags OpenSSH < 10.6p2 ONLY on Linux musl libc without PAM', () => {
      const alpineVuln = evaluateOpenSshMuslRisk({
        sshdVersionRaw: 'OpenSSH_10.6p1, OpenSSL 3.5.0',
        lddOutput: '\t/lib/ld-musl-x86_64.so.1 (0x7f1234560000)\n\tlibcrypto.so.3 => /usr/lib/libcrypto.so.3\n',
      });
      expect(alpineVuln.vulnerable).toBe(true);
      expect(alpineVuln.version).toBe('10.6p1');
      expect(alpineVuln.detail).toContain('CVE-2026-123158');
    });

    it('does not false-positive on Ubuntu glibc, musl with PAM, patched >= 10.6p2, or failed/empty ldd output', () => {
      const ubuntuGlibc = evaluateOpenSshMuslRisk({
        sshdVersionRaw: 'OpenSSH_9.6p1 Ubuntu-3ubuntu13.11',
        lddOutput: '\tlibc.so.6 => /lib/x86_64-linux-gnu/libc.so.6\n\tlibpam.so.0 => /lib/x86_64-linux-gnu/libpam.so.0\n',
      });
      expect(ubuntuGlibc.vulnerable).toBe(false);
      expect(ubuntuGlibc.indeterminate).toBeUndefined();

      const muslWithPam = evaluateOpenSshMuslRisk({
        sshdVersionRaw: 'OpenSSH_10.6p1, OpenSSL 3.5.0',
        lddOutput: '\t/lib/ld-musl-x86_64.so.1\n\tlibpam.so.0 => /usr/lib/libpam.so.0\n',
      });
      expect(muslWithPam.vulnerable).toBe(false);
      expect(muslWithPam.detail).toContain('PAM linked');

      const alpinePatched = evaluateOpenSshMuslRisk({
        sshdVersionRaw: 'OpenSSH_10.6p2, OpenSSL 3.5.0',
        lddOutput: '\t/lib/ld-musl-x86_64.so.1\n',
      });
      expect(alpinePatched.vulnerable).toBe(false);

      const noLdd = evaluateOpenSshMuslRisk({
        sshdVersionRaw: 'OpenSSH_10.6p1',
        lddOutput: '   ',
      });
      expect(noLdd.vulnerable).toBe(false);
      expect(noLdd.indeterminate).toBe(true);
      expect(noLdd.detail).toContain('could not be determined');

      const lddErrText = evaluateOpenSshMuslRisk({
        sshdVersionRaw: 'OpenSSH_10.6p1',
        lddOutput: 'not a dynamic executable',
      });
      expect(lddErrText.vulnerable).toBe(false);
      expect(lddErrText.indeterminate).toBe(true);
      expect(lddErrText.detail).not.toContain('glibc');

      const unknown = evaluateOpenSshMuslRisk({ sshdVersionRaw: 'unknown', lddOutput: 'ld-musl-x86_64.so.1' });
      expect(unknown.vulnerable).toBe(false);
      expect(unknown.indeterminate).toBe(true);
    });
  });

  describe('compareSemver anti-ReDoS guard', () => {
    it('evaluates malformed long prerelease suffixes in linear time (<50ms)', () => {
      const start = performance.now();
      expect(compareSemver(`1.0.0-alpha${'1'.repeat(100)}x`, '1.0.0')).toBe(0);
      expect(compareSemver(`26.2.2-rc${'1'.repeat(100)}x`, '26.2.2')).toBe(0);
      expect(compareSemver('26.2.2-rc.1.2', '26.2.2')).toBe(-1);
      const elapsedMs = performance.now() - start;
      expect(elapsedMs).toBeLessThan(50);
    });
  });
});
