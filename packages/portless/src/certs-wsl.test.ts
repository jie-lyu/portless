import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

const mockState = vi.hoisted(() => ({
  actualExecFileSync: null as typeof import("node:child_process").execFileSync | null,
  accessDeniedOverrides: new Set<string>(),
  accessOverrides: new Set<string>(),
  copyDisabled: false,
  existsOverrides: new Map<string, boolean>(),
  readOverrides: new Map<string, string>(),
}));

const execFileSyncMock = vi.hoisted(() => vi.fn());

vi.mock("node:child_process", async () => {
  const actual = await vi.importActual<typeof import("node:child_process")>("node:child_process");
  mockState.actualExecFileSync = actual.execFileSync;
  execFileSyncMock.mockImplementation(actual.execFileSync as never);
  return {
    ...actual,
    execFileSync: execFileSyncMock,
  };
});

vi.mock("node:fs", async () => {
  const actual = await vi.importActual<typeof import("node:fs")>("node:fs");

  return {
    ...actual,
    accessSync: ((filePath: fs.PathLike, mode?: number) => {
      const key = String(filePath);
      if (mockState.accessOverrides.has(key)) return;
      if (mockState.accessDeniedOverrides.has(key)) {
        throw Object.assign(new Error(`ENOENT: no such file or directory, access '${key}'`), {
          code: "ENOENT",
        });
      }
      return actual.accessSync(filePath, mode);
    }) as typeof actual.accessSync,
    copyFileSync: ((src: fs.PathLike, dest: fs.PathLike, mode?: number) => {
      if (mockState.copyDisabled) return;
      return actual.copyFileSync(src, dest, mode);
    }) as typeof actual.copyFileSync,
    existsSync: ((filePath: fs.PathLike) => {
      const override = mockState.existsOverrides.get(String(filePath));
      if (override !== undefined) return override;
      return actual.existsSync(filePath);
    }) as typeof actual.existsSync,
    readFileSync: ((
      filePath: fs.PathOrFileDescriptor,
      options?: fs.ObjectEncodingOptions | BufferEncoding | null
    ) => {
      const override = mockState.readOverrides.get(String(filePath));
      if (override !== undefined) {
        if (typeof options === "string" || (options && options.encoding)) {
          return override;
        }
        return Buffer.from(override);
      }
      return actual.readFileSync(filePath, options as never);
    }) as typeof actual.readFileSync,
  };
});

import { ensureCerts, isCATrusted, trustCA, untrustCA } from "./certs.js";

const ORIGINAL_PLATFORM = process.platform;
const ORIGINAL_WSL_DISTRO_NAME = process.env.WSL_DISTRO_NAME;
const LINUX_CA_DIR = "/usr/local/share/ca-certificates";
const LINUX_CA_PATH = path.join(LINUX_CA_DIR, "portless-ca.crt");
const ALL_LINUX_CA_PATHS = [
  LINUX_CA_PATH,
  "/etc/ca-certificates/trust-source/anchors/portless-ca.crt",
  "/etc/pki/ca-trust/source/anchors/portless-ca.crt",
  "/etc/pki/trust/anchors/portless-ca.crt",
];
const WINDOWS_CERTUTIL_COMMANDS = new Set(["certutil.exe", "/mnt/c/Windows/System32/certutil.exe"]);

function setLinuxWslPlatform(): void {
  Object.defineProperty(process, "platform", { value: "linux" });
  process.env.WSL_DISTRO_NAME = "Ubuntu";
}

function isWindowsCertutilCall(command: unknown, args: unknown, expectedArgs: string[]): boolean {
  return (
    typeof command === "string" &&
    WINDOWS_CERTUTIL_COMMANDS.has(command) &&
    Array.isArray(args) &&
    args.join("\0") === expectedArgs.join("\0")
  );
}

function execActual(command: unknown, args: unknown, options: unknown): string | Buffer {
  return mockState.actualExecFileSync!(command as never, args as never, options as never);
}

function mockWindowsStore(
  fingerprint: string,
  isTrusted: () => boolean,
  onDelete?: () => void
): void {
  execFileSyncMock.mockImplementation((command, args, options) => {
    if (isWindowsCertutilCall(command, args, ["-store", "-user", "Root"])) {
      return isTrusted() ? `Cert Hash(sha1): ${fingerprint}\r\n` : "Cert Hash(sha1): DEAD BEEF\r\n";
    }
    if (
      onDelete &&
      isWindowsCertutilCall(command, args, ["-delstore", "-user", "Root", "portless Local CA"])
    ) {
      onDelete();
      return "CertUtil: -delstore command completed successfully.\r\n";
    }
    return execActual(command, args, options);
  });
}

describe("WSL CA trust", () => {
  let tmpDir: string;

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "portless-certs-wsl-test-"));
    mockState.accessDeniedOverrides.clear();
    mockState.accessOverrides.clear();
    mockState.copyDisabled = false;
    mockState.existsOverrides.clear();
    mockState.readOverrides.clear();
    execFileSyncMock.mockClear();
    execFileSyncMock.mockImplementation(mockState.actualExecFileSync as never);
  });

  afterEach(() => {
    Object.defineProperty(process, "platform", { value: ORIGINAL_PLATFORM });
    if (ORIGINAL_WSL_DISTRO_NAME === undefined) {
      delete process.env.WSL_DISTRO_NAME;
    } else {
      process.env.WSL_DISTRO_NAME = ORIGINAL_WSL_DISTRO_NAME;
    }
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it("trusts the host Windows store when running inside WSL", () => {
    const certs = ensureCerts(tmpDir);
    setLinuxWslPlatform();

    mockState.copyDisabled = true;
    mockState.existsOverrides.set(LINUX_CA_DIR, true);

    execFileSyncMock.mockImplementation((command, args, options) => {
      if (command === "update-ca-certificates") {
        return "";
      }
      if (command === "wslpath") {
        expect(args).toEqual(["-w", certs.caPath]);
        return "C:\\Users\\test\\ca.pem\r\n";
      }
      if (
        isWindowsCertutilCall(command, args, [
          "-addstore",
          "-user",
          "Root",
          "C:\\Users\\test\\ca.pem",
        ])
      ) {
        return "CertUtil: -addstore command completed successfully.\r\n";
      }
      return execActual(command, args, options);
    });

    expect(trustCA(tmpDir)).toEqual({ trusted: true });
  });

  it("treats WSL trust as complete only when Linux and host Windows both trust the CA", () => {
    const certs = ensureCerts(tmpDir);
    setLinuxWslPlatform();

    const caPem = fs.readFileSync(certs.caPath, "utf-8");
    const fingerprint = new crypto.X509Certificate(caPem).fingerprint.replace(/:/g, " ");

    mockState.accessOverrides.add(LINUX_CA_PATH);
    mockState.readOverrides.set(LINUX_CA_PATH, caPem);

    mockWindowsStore(fingerprint, () => true);
    expect(isCATrusted(tmpDir)).toBe(true);

    mockWindowsStore(fingerprint, () => false);
    expect(isCATrusted(tmpDir)).toBe(false);
  });

  it("removes host Windows trust even when Linux trust is absent", () => {
    const certs = ensureCerts(tmpDir);
    setLinuxWslPlatform();

    const caPem = fs.readFileSync(certs.caPath, "utf-8");
    const fingerprint = new crypto.X509Certificate(caPem).fingerprint.replace(/:/g, " ");
    let windowsTrusted = true;

    for (const caPath of ALL_LINUX_CA_PATHS) {
      mockState.accessDeniedOverrides.add(caPath);
    }

    mockWindowsStore(
      fingerprint,
      () => windowsTrusted,
      () => {
        windowsTrusted = false;
      }
    );

    expect(isCATrusted(tmpDir)).toBe(false);
    expect(untrustCA(tmpDir)).toEqual({ removed: true });
    expect(windowsTrusted).toBe(false);
  });
});
