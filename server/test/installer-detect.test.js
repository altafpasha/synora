import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);
const THIS_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(THIS_DIR, "../..");
const DETECT_SCRIPT = path.join(REPO_ROOT, "installer/lib/system-detect.sh");
const BOOTSTRAP_SCRIPT = path.join(REPO_ROOT, "docs/install.sh");

async function runDetect({ memTotalKb, memAvailKb, cpuCores, arch, rootDir, osRelease }) {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "synora-detect-"));
  const meminfoPath = path.join(tmpDir, "meminfo");
  const osReleasePath = path.join(tmpDir, "os-release");

  await fs.writeFile(
    meminfoPath,
    `MemTotal:       ${memTotalKb} kB\nMemAvailable:   ${memAvailKb ?? memTotalKb} kB\nSwapTotal:      0 kB\n`,
    "utf8",
  );
  await fs.writeFile(
    osReleasePath,
    osRelease ?? 'ID=ubuntu\nVERSION_ID="24.04"\nPRETTY_NAME="Ubuntu 24.04 LTS"\nVERSION_CODENAME=noble\n',
    "utf8",
  );

  try {
    const { stdout } = await execFileAsync("bash", [DETECT_SCRIPT, "--json", rootDir ?? tmpDir], {
      env: {
        ...process.env,
        SYNORA_MEMINFO_FILE: meminfoPath,
        SYNORA_OS_RELEASE_FILE: osReleasePath,
        SYNORA_CPU_CORES: String(cpuCores),
        SYNORA_ARCH: arch,
        SYNORA_DISK_KB: String(20 * 1048576),
        SYNORA_DOCKER_STATUS: "ready",
        SYNORA_PORTS_IN_USE: "",
      },
    });
    return JSON.parse(stdout);
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
}

describe("Synora installer system detection and mode recommendations", () => {
  const tempDirs = [];

  afterEach(async () => {
    while (tempDirs.length > 0) {
      await fs.rm(tempDirs.pop(), { recursive: true, force: true });
    }
  });

  it("recommends Lite Mode for 1 GB RAM / 1 CPU", async () => {
    const report = await runDetect({
      memTotalKb: 1024 * 1024,
      cpuCores: 1,
      arch: "x86_64",
    });
    assert.equal(report.totalRamMb, 1024);
    assert.equal(report.swapMb, 0);
    assert.equal(report.cpuCores, 1);
    assert.equal(report.recommendedMode, "lite");
    assert.equal(report.lowRamWarning, false);
  });

  it("recommends Standard Mode for 2 GB RAM / 2 CPUs", async () => {
    const report = await runDetect({
      memTotalKb: 2048 * 1024,
      cpuCores: 2,
      arch: "x86_64",
    });
    assert.equal(report.totalRamMb, 2048);
    assert.equal(report.cpuCores, 2);
    assert.equal(report.recommendedMode, "standard");
    assert.equal(report.lowRamWarning, false);
  });

  it("recommends Standard Mode for 4 GB RAM / 4 CPUs", async () => {
    const report = await runDetect({
      memTotalKb: 4096 * 1024,
      cpuCores: 4,
      arch: "aarch64",
    });
    assert.equal(report.totalRamMb, 4096);
    assert.equal(report.cpuCores, 4);
    assert.equal(report.recommendedMode, "standard");
    assert.equal(report.lowRamWarning, false);
  });

  it("recommends Lite Mode for mixed configuration (2 GB RAM / 1 CPU)", async () => {
    const report = await runDetect({
      memTotalKb: 2048 * 1024,
      cpuCores: 1,
      arch: "x86_64",
    });
    assert.equal(report.recommendedMode, "lite");
    assert.equal(report.lowRamWarning, false);
  });

  it("triggers low RAM warning below 1 GB RAM", async () => {
    const report = await runDetect({
      memTotalKb: 512 * 1024,
      cpuCores: 1,
      arch: "x86_64",
    });
    assert.equal(report.totalRamMb, 512);
    assert.equal(report.lowRamWarning, true);
    assert.equal(report.recommendedMode, "lite");
  });

  it("detects ARM64 and AMD64 architectures accurately", async () => {
    const armReport = await runDetect({
      memTotalKb: 2048 * 1024,
      cpuCores: 2,
      arch: "aarch64",
    });
    assert.equal(armReport.arch, "ARM64");

    const amdReport = await runDetect({
      memTotalKb: 2048 * 1024,
      cpuCores: 2,
      arch: "x86_64",
    });
    assert.equal(amdReport.arch, "AMD64");
  });

  it("detects none, lite, standard, and legacy existing installations", async () => {
    const fakeRoot = await fs.mkdtemp(path.join(os.tmpdir(), "synora-existing-"));
    tempDirs.push(fakeRoot);

    const noneReport = await runDetect({
      memTotalKb: 2048 * 1024,
      cpuCores: 2,
      arch: "x86_64",
      rootDir: fakeRoot,
    });
    assert.equal(noneReport.existingInstall, "none");

    await fs.mkdir(path.join(fakeRoot, "deployment/lite"), { recursive: true });
    await fs.writeFile(path.join(fakeRoot, "deployment/lite/.env"), "SYNORA_MODE=lite\n");
    const liteReport = await runDetect({
      memTotalKb: 2048 * 1024,
      cpuCores: 2,
      arch: "x86_64",
      rootDir: fakeRoot,
    });
    assert.equal(liteReport.existingInstall, "lite");

    await fs.mkdir(path.join(fakeRoot, "deployment/standard"), { recursive: true });
    await fs.writeFile(path.join(fakeRoot, "deployment/standard/.env"), "SYNORA_MODE=standard\n");
    const stdReport = await runDetect({
      memTotalKb: 2048 * 1024,
      cpuCores: 2,
      arch: "x86_64",
      rootDir: fakeRoot,
    });
    assert.equal(stdReport.existingInstall, "standard");

    await fs.rm(path.join(fakeRoot, "deployment/lite"), { recursive: true, force: true });
    await fs.rm(path.join(fakeRoot, "deployment/standard"), { recursive: true, force: true });
    await fs.writeFile(path.join(fakeRoot, "deployment/.env"), "SYNORA_API_KEY=abc\n");
    const legacyReport = await runDetect({
      memTotalKb: 2048 * 1024,
      cpuCores: 2,
      arch: "x86_64",
      rootDir: fakeRoot,
    });
    assert.equal(legacyReport.existingInstall, "legacy");
  });

  it("recognizes Ubuntu 22.04, 24.04, 26.04, and 26.04.1 LTS in system-detect and bootstrapper", async () => {
    const supportedCases = [
      {
        version: "22.04",
        codename: "jammy",
        pretty: "Ubuntu 22.04.4 LTS",
        arch: "x86_64",
      },
      {
        version: "24.04",
        codename: "noble",
        pretty: "Ubuntu 24.04 LTS",
        arch: "x86_64",
      },
      {
        version: "26.04",
        codename: "resolute",
        pretty: "Ubuntu 26.04 LTS",
        arch: "x86_64",
      },
      {
        version: "26.04",
        codename: "resolute",
        pretty: "Ubuntu 26.04.1 LTS",
        arch: "aarch64",
      },
    ];

    for (const entry of supportedCases) {
      const osRelease = `ID=ubuntu\nVERSION_ID="${entry.version}"\nPRETTY_NAME="${entry.pretty}"\nVERSION_CODENAME=${entry.codename}\nUBUNTU_CODENAME=${entry.codename}\n`;
      const report = await runDetect({
        memTotalKb: 2048 * 1024,
        cpuCores: 2,
        arch: entry.arch,
        osRelease,
      });
      assert.equal(report.osId, "ubuntu");
      assert.equal(report.osVersion, entry.version);
      assert.equal(report.osCodename, entry.codename);
      assert.equal(report.osSupported, true);

      const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "synora-boot-"));
      tempDirs.push(tmpDir);
      const osFile = path.join(tmpDir, "os-release");
      const targetDir = path.join(tmpDir, "opt-synora");
      await fs.writeFile(osFile, osRelease, "utf8");

      const { stdout } = await execFileAsync("bash", [BOOTSTRAP_SCRIPT, "--dry-run"], {
        env: {
          ...process.env,
          SYNORA_OS_RELEASE_FILE: osFile,
          SYNORA_ARCH: entry.arch,
          SYNORA_INSTALL_DIR: targetDir,
          SYNORA_ALLOW_NON_ROOT: "1",
          SYNORA_NO_APT: "1",
        },
      });
      assert.match(stdout, new RegExp(entry.pretty.replace(".", "\\.")));
    }
  });

  it("rejects unsupported OS by default and permits --allow-unsupported-os override", async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "synora-unsup-"));
    tempDirs.push(tmpDir);
    const osFile = path.join(tmpDir, "os-release");
    const targetDir = path.join(tmpDir, "opt-synora");
    const unsupportedOs = 'ID=ubuntu\nVERSION_ID="25.10"\nPRETTY_NAME="Ubuntu 25.10"\nVERSION_CODENAME=questing\n';
    await fs.writeFile(osFile, unsupportedOs, "utf8");

    const detectReport = await runDetect({
      memTotalKb: 2048 * 1024,
      cpuCores: 2,
      arch: "x86_64",
      osRelease: unsupportedOs,
    });
    assert.equal(detectReport.osSupported, false);

    await assert.rejects(
      execFileAsync("bash", [BOOTSTRAP_SCRIPT, "--dry-run"], {
        env: {
          ...process.env,
          SYNORA_OS_RELEASE_FILE: osFile,
          SYNORA_ARCH: "x86_64",
          SYNORA_INSTALL_DIR: targetDir,
          SYNORA_ALLOW_NON_ROOT: "1",
          SYNORA_NO_APT: "1",
        },
      }),
      (err) => {
        assert.equal(err.code, 1);
        assert.match(err.stderr, /Unsupported operating system: 'Ubuntu 25\.10'/);
        assert.match(err.stderr, /Ubuntu 26\.04 LTS/);
        return true;
      },
    );

    const overrideRun = await execFileAsync(
      "bash",
      [BOOTSTRAP_SCRIPT, "--dry-run", "--allow-unsupported-os"],
      {
        env: {
          ...process.env,
          SYNORA_OS_RELEASE_FILE: osFile,
          SYNORA_ARCH: "x86_64",
          SYNORA_INSTALL_DIR: targetDir,
          SYNORA_ALLOW_NON_ROOT: "1",
          SYNORA_NO_APT: "1",
        },
      },
    );
    assert.match(overrideRun.stderr, /Bypassing OS check/);
    assert.match(overrideRun.stdout, /Dry run complete/);
  });

  it("detects existing installation in bootstrapper and supports --upgrade flag", async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "synora-upg-flag-"));
    tempDirs.push(tmpDir);
    const osFile = path.join(tmpDir, "os-release");
    const targetDir = path.join(tmpDir, "opt-synora");
    await fs.writeFile(
      osFile,
      'ID=ubuntu\nVERSION_ID="26.04"\nPRETTY_NAME="Ubuntu 26.04.1 LTS"\nVERSION_CODENAME=resolute\n',
      "utf8",
    );
    await fs.mkdir(path.join(targetDir, "deployment/lite"), { recursive: true });
    await fs.writeFile(path.join(targetDir, "deployment/lite/.env"), "SYNORA_MODE=lite\n");
    await fs.writeFile(path.join(targetDir, "manifest.json"), JSON.stringify({ version: "0.3.1" }));

    // Dry-run refuses without --upgrade / --confirm-existing
    await assert.rejects(
      execFileAsync("bash", [BOOTSTRAP_SCRIPT, "--dry-run"], {
        env: {
          ...process.env,
          SYNORA_OS_RELEASE_FILE: osFile,
          SYNORA_ARCH: "x86_64",
          SYNORA_INSTALL_DIR: targetDir,
          SYNORA_ALLOW_NON_ROOT: "1",
          SYNORA_NO_APT: "1",
        },
      }),
      (err) => {
        assert.equal(err.code, 1);
        assert.match(err.stderr, /Lite Mode deployment, installed=0\.3\.1/);
        return true;
      },
    );

    // Passing --upgrade cleanly confirms in-place upgrade
    const upgRun = await execFileAsync("bash", [BOOTSTRAP_SCRIPT, "--dry-run", "--upgrade"], {
      env: {
        ...process.env,
        SYNORA_OS_RELEASE_FILE: osFile,
        SYNORA_ARCH: "x86_64",
        SYNORA_INSTALL_DIR: targetDir,
        SYNORA_ALLOW_NON_ROOT: "1",
        SYNORA_NO_APT: "1",
        SYNORA_CHECK_UPDATES: "0",
      },
    });
    assert.match(upgRun.stdout, /Upgrading existing Synora installation .*installed=0\.3\.1/);
    assert.match(upgRun.stdout, /Dry run complete/);

    // Passing --version latest --upgrade --no-cache resolves target tag cleanly
    const latestRun = await execFileAsync(
      "bash",
      [BOOTSTRAP_SCRIPT, "--dry-run", "--upgrade", "--version", "latest", "--no-cache"],
      {
        env: {
          ...process.env,
          SYNORA_OS_RELEASE_FILE: osFile,
          SYNORA_ARCH: "x86_64",
          SYNORA_INSTALL_DIR: targetDir,
          SYNORA_ALLOW_NON_ROOT: "1",
          SYNORA_NO_APT: "1",
          SYNORA_LATEST_TAG: "0.4.2",
        },
      },
    );
    assert.match(latestRun.stdout, /Resolved latest Synora release tag: 0\.4\.2/);
    assert.match(latestRun.stdout, /-> 0\.4\.2/);
    assert.match(latestRun.stdout, /version=0\.4\.2/);

    // Dedicated installer/upgrade.sh dry-run accepts --version latest --no-cache cleanly
    const upgHelperScript = path.join(REPO_ROOT, "installer/upgrade.sh");
    const helperDry = await execFileAsync(
      "bash",
      [upgHelperScript, "--dry-run", "--version", "latest", "--no-cache"],
    );
    assert.match(helperDry.stdout, /would fetch Synora 'latest'.*--upgrade --no-cache/);

    // Execute installer/upgrade.sh end-to-end against real docs/install.sh without Unknown option errors
    const helperExec = await execFileAsync(
      "bash",
      [upgHelperScript, "--dry-run", "--version", "latest", "--no-cache", "--dir", targetDir],
      {
        env: {
          ...process.env,
          SYNORA_BOOTSTRAP_SCRIPT: BOOTSTRAP_SCRIPT,
          SYNORA_OS_RELEASE_FILE: osFile,
          SYNORA_ARCH: "x86_64",
          SYNORA_ALLOW_NON_ROOT: "1",
          SYNORA_NO_APT: "1",
          SYNORA_LATEST_TAG: "0.4.3",
        },
      },
    );
    assert.match(helperExec.stdout, /Resolved latest Synora release tag: 0\.4\.3/);
    assert.match(helperExec.stdout, /Upgrading existing Synora installation .*-> 0\.4\.3/);
    assert.match(helperExec.stdout, /Dry run complete/);
  });

  it("handles Existing Synora directory without .env on 1 GB RAM VPS cleanly", async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "synora-dir-only-"));
    tempDirs.push(tmpDir);
    const osFile = path.join(tmpDir, "os-release");
    const targetDir = path.join(tmpDir, "opt-synora");
    await fs.writeFile(
      osFile,
      'ID=ubuntu\nVERSION_ID="24.04"\nPRETTY_NAME="Ubuntu 24.04 LTS"\nVERSION_CODENAME=noble\n',
      "utf8",
    );
    await fs.mkdir(path.join(targetDir, "installer"), { recursive: true });
    await fs.writeFile(path.join(targetDir, "installer/install.sh"), "#!/usr/bin/env bash\n");
    await fs.writeFile(path.join(targetDir, "manifest.json"), JSON.stringify({ version: "0.4.1" }));

    const confirmRun = await execFileAsync(
      "bash",
      [BOOTSTRAP_SCRIPT, "--dry-run", "--confirm-existing"],
      {
        env: {
          ...process.env,
          SYNORA_OS_RELEASE_FILE: osFile,
          SYNORA_ARCH: "x86_64",
          SYNORA_INSTALL_DIR: targetDir,
          SYNORA_ALLOW_NON_ROOT: "1",
          SYNORA_NO_APT: "1",
          SYNORA_CHECK_UPDATES: "0",
          SYNORA_SKIP_SWAP: "1",
        },
      },
    );
    assert.match(confirmRun.stdout, /Existing Synora directory, installed=0\.4\.1/);
    assert.match(confirmRun.stdout, /Dry run complete/);
  });
});
