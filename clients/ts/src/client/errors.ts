/** A failure of the client or of a running tunnel. */
export class SelvageTunnelClientError extends Error {
  /** The bridge's `attach_error` code, when attaching failed. */
  readonly code: string | undefined;

  constructor(message: string, options: { code?: string; cause?: unknown } = {}) {
    super(message, options.cause === undefined ? undefined : { cause: options.cause });
    this.name = "SelvageTunnelClientError";
    this.code = options.code;
  }
}

/** A failure reading or writing the local tunnel store. */
export class SelvageTunnelStorageError extends Error {
  constructor(message: string, options: { cause?: unknown } = {}) {
    super(message, options.cause === undefined ? undefined : { cause: options.cause });
    this.name = "SelvageTunnelStorageError";
  }
}

/** A fatal `attach_error` from the bridge. */
export class SelvageTunnelAttachError extends SelvageTunnelClientError {
  constructor(code: string) {
    super(
      code === "route_conflict"
        ? `Bridge attach failed: ${code} (another client holds a route)`
        : `Bridge attach failed: ${code}`,
      { code },
    );
    this.name = "SelvageTunnelAttachError";
  }
}
