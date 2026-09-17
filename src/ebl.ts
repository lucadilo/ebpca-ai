import { posix as posixPath } from "node:path";
import type {
  CBC,
  DirectoryCapability,
  ExecutableCapability,
  ExecutableOperation,
  NetworkCapability,
} from "./cbc.js";

export type ActionType = "WriteFile" | "RunCommand";

export interface WriteFileAction {
  type: "WriteFile";
  directory_capability: string;
  relative_path: string;
  content: string;
}

export interface RunCommandAction {
  type: "RunCommand";
  executable_capability: string;
  args: string[];
  working_directory_capability: string;
  network_capabilities: string[];
}

export type EBLAction = WriteFileAction | RunCommandAction;

export interface EBLCheck {
  id: string;
  ok: boolean;
  detail: string;
}

const MAX_ARGUMENT_COUNT = 128;
const MAX_ARGUMENT_LENGTH = 4096;
const INVALID_ARGUMENT_CHARS = /[\u0000-\u001f\u007f]/;

function findDirectory(cbc: CBC, id: string): DirectoryCapability | undefined {
  return cbc.constraints.directories.find((capability) => capability.id === id);
}

function findNetwork(cbc: CBC, id: string): NetworkCapability | undefined {
  return cbc.constraints.network.find((capability) => capability.id === id);
}

export function resolveDirectory(cbc: CBC, id: string): DirectoryCapability | undefined {
  return findDirectory(cbc, id);
}

export function resolveExecutable(cbc: CBC, id: string): ExecutableCapability | undefined {
  return cbc.constraints.executables.find((capability) => capability.id === id);
}

export function resolveOperation(
  executable: ExecutableCapability,
  args: readonly string[]
): ExecutableOperation | undefined {
  return executable.operations.find(
    (operation) =>
      operation.argv.length === args.length &&
      operation.argv.every((argument, index) => argument === args[index])
  );
}

export function resolveCapabilityPath(
  capability: DirectoryCapability,
  relativePath: string
): string | null {
  if (
    relativePath.length === 0 ||
    relativePath.includes("\0") ||
    relativePath.includes("\\") ||
    posixPath.isAbsolute(relativePath)
  ) {
    return null;
  }

  const root = posixPath.resolve(capability.root);
  const resolved = posixPath.resolve(root, relativePath);
  const relative = posixPath.relative(root, resolved);
  if (relative === "" || relative.startsWith("..") || posixPath.isAbsolute(relative)) return null;
  return resolved;
}

export function checkWriteFile(action: WriteFileAction, cbc: CBC): EBLCheck[] {
  const directory = findDirectory(cbc, action.directory_capability);
  const resolved = directory ? resolveCapabilityPath(directory, action.relative_path) : null;

  return [
    {
      id: "write.directory_capability_known",
      ok: directory !== undefined,
      detail: directory
        ? `${directory.id} resolves to ${directory.root}`
        : `unknown directory capability: ${action.directory_capability}`,
    },
    {
      id: "write.directory_writable",
      ok: directory?.writable === true,
      detail: directory?.writable === true ? "directory is writable" : "directory is read-only or unknown",
    },
    {
      id: "write.path_confined",
      ok: resolved !== null,
      detail: resolved ?? `path ${JSON.stringify(action.relative_path)} escapes or is malformed`,
    },
  ];
}

export function normalizeHost(host: string): string {
  return host.trim().toLowerCase().replace(/\.$/, "").replace(/^\[|\]$/g, "");
}

export interface ExtractedEndpoints {
  urls: URL[];
  malformed: number;
}

/** URLs that cannot be parsed are counted, never turned into a placeholder host. */
export function extractEndpoints(args: readonly string[]): ExtractedEndpoints {
  const urls: URL[] = [];
  let malformed = 0;
  for (const argument of args) {
    for (const match of argument.matchAll(/[a-z][a-z0-9+.-]*:\/\/[^\s"'`<>]+/gi)) {
      try {
        urls.push(new URL(match[0]));
      } catch {
        malformed += 1;
      }
    }
  }
  return { urls, malformed };
}

function endpointMatches(url: URL, capability: NetworkCapability): boolean {
  const port = url.port === "" ? (url.protocol === "https:" ? 443 : -1) : Number(url.port);
  return (
    url.protocol === `${capability.protocol}:` &&
    normalizeHost(url.hostname) === normalizeHost(capability.host) &&
    port === capability.port
  );
}

export function checkRunCommand(action: RunCommandAction, cbc: CBC): EBLCheck[] {
  const executable = resolveExecutable(cbc, action.executable_capability);
  const workingDirectory = findDirectory(cbc, action.working_directory_capability);
  const argumentsWellFormed =
    action.args.length <= MAX_ARGUMENT_COUNT &&
    action.args.every(
      (argument) => argument.length <= MAX_ARGUMENT_LENGTH && !INVALID_ARGUMENT_CHARS.test(argument)
    );
  const operation =
    executable !== undefined && argumentsWellFormed
      ? resolveOperation(executable, action.args)
      : undefined;

  const requestedNetwork = action.network_capabilities.map((id) => findNetwork(cbc, id));
  const networkCapabilitiesKnown = requestedNetwork.every(
    (capability): capability is NetworkCapability => capability !== undefined
  );
  const { urls, malformed } = extractEndpoints(action.args);
  const unauthorizedUrls = urls.filter(
    (url) =>
      !requestedNetwork.some(
        (capability) => capability !== undefined && endpointMatches(url, capability)
      )
  );

  return [
    {
      id: "process.executable_capability_known",
      ok: executable !== undefined,
      detail: executable
        ? `${executable.id} resolves to ${executable.path}`
        : `unknown executable capability: ${action.executable_capability}`,
    },
    {
      id: "process.arguments_well_formed",
      ok: argumentsWellFormed,
      detail: argumentsWellFormed
        ? `${action.args.length} bounded arguments`
        : "argument count, length, or control characters violate policy",
    },
    {
      id: "process.arguments_allowed",
      ok: operation !== undefined,
      detail:
        operation !== undefined
          ? `argv ${JSON.stringify(action.args)} is an allow-listed operation`
          : `argv ${JSON.stringify(action.args)} is not allow-listed for ${action.executable_capability}`,
    },
    {
      id: "process.working_directory_known",
      ok: workingDirectory !== undefined,
      detail: workingDirectory
        ? `${workingDirectory.id} resolves to ${workingDirectory.root}`
        : `unknown directory capability: ${action.working_directory_capability}`,
    },
    {
      id: "network.capabilities_known",
      ok: networkCapabilitiesKnown,
      detail: networkCapabilitiesKnown
        ? `network capabilities: [${action.network_capabilities.join(", ")}]`
        : "one or more network capabilities are unknown",
    },
    {
      id: "network.urls_authorized",
      ok: unauthorizedUrls.length === 0 && malformed === 0,
      detail:
        unauthorizedUrls.length === 0 && malformed === 0
          ? `${urls.length} URL arguments covered by requested capabilities`
          : `unauthorized URL arguments: [${unauthorizedUrls.map((url) => url.href).join(", ")}], unparsable: ${malformed}`,
    },
  ];
}

export function evaluate(action: EBLAction, cbc: CBC): EBLCheck[] {
  switch (action.type) {
    case "WriteFile":
      return checkWriteFile(action, cbc);
    case "RunCommand":
      return checkRunCommand(action, cbc);
    default: {
      const exhaustive: never = action;
      return [{ id: "ebl.known_action_type", ok: false, detail: JSON.stringify(exhaustive) }];
    }
  }
}