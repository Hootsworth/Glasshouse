export interface PaginationParams {
  readonly limit: number;
  readonly cursor?: string;
}

export interface PaginatedResult<T> {
  readonly items: readonly T[];
  readonly nextCursor?: string;
}

export class PaginationError extends Error {
  readonly code = "invalid_pagination";

  constructor(message: string) {
    super(message);
    this.name = "PaginationError";
  }
}

export function parsePaginationQuery(
  url: URL,
  defaultLimit = 50,
  maxLimit = 200,
): PaginationParams {
  const limitParam = url.searchParams.get("limit");
  let limit = defaultLimit;
  if (limitParam !== null) {
    if (!/^[1-9][0-9]{0,3}$/.test(limitParam)) {
      throw new PaginationError("Query parameter 'limit' must be a positive integer");
    }
    const parsed = Number.parseInt(limitParam, 10);
    if (!Number.isSafeInteger(parsed) || parsed < 1 || parsed > maxLimit) {
      throw new PaginationError(`Query parameter 'limit' must be between 1 and ${maxLimit}`);
    }
    limit = parsed;
  }

  const cursorParam = url.searchParams.get("cursor");
  if (cursorParam !== null) {
    if (cursorParam.length === 0 || cursorParam.length > 512 || !/^[A-Za-z0-9_-]+$/.test(cursorParam)) {
      throw new PaginationError("Query parameter 'cursor' is malformed");
    }
    return { limit, cursor: cursorParam };
  }

  return { limit };
}

export function encodeCursorToken(payload: { readonly k: string; readonly id: string }): string {
  return Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
}

export function decodeCursorToken(cursor: string): { readonly k: string; readonly id: string } {
  try {
    const parsed = JSON.parse(Buffer.from(cursor, "base64url").toString("utf8")) as {
      k?: unknown;
      id?: unknown;
    };
    if (typeof parsed.k === "string" && typeof parsed.id === "string" && parsed.id.length > 0) {
      return { k: parsed.k, id: parsed.id };
    }
    throw new PaginationError("Pagination cursor payload is invalid");
  } catch (error) {
    if (error instanceof PaginationError) throw error;
    throw new PaginationError("Pagination cursor could not be decoded");
  }
}

export function paginateCursorItems<T>(
  items: readonly T[],
  getTuple: (item: T) => { readonly sortKey: string; readonly id: string },
  params: PaginationParams,
): PaginatedResult<T> {
  const sorted = [...items].sort((a, b) => {
    const ka = getTuple(a);
    const kb = getTuple(b);
    const cmp = kb.sortKey.localeCompare(ka.sortKey);
    return cmp !== 0 ? cmp : kb.id.localeCompare(ka.id);
  });

  const cursorTuple = params.cursor ? decodeCursorToken(params.cursor) : undefined;
  const filtered = cursorTuple
    ? sorted.filter((item) => {
        const current = getTuple(item);
        const cmp = current.sortKey.localeCompare(cursorTuple.k);
        return cmp < 0 || (cmp === 0 && current.id.localeCompare(cursorTuple.id) < 0);
      })
    : sorted;

  const page = filtered.slice(0, params.limit);
  const last = page[page.length - 1];
  const hasMore = filtered.length > page.length;
  const nextCursor =
    hasMore && last
      ? encodeCursorToken({ k: getTuple(last).sortKey, id: getTuple(last).id })
      : undefined;

  return {
    items: page,
    ...(nextCursor === undefined ? {} : { nextCursor }),
  };
}
