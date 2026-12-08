/** An error whose status, code and message are safe to return to the client. */
export class AppError extends Error {
  constructor(
    readonly statusCode: number,
    readonly code: string,
    message: string,
    readonly details?: unknown,
  ) {
    super(message);
    this.name = 'AppError';
  }
}

export const notFound = (what = 'Resource') => new AppError(404, 'not_found', `${what} not found`);
export const forbidden = (message = 'You do not have permission for this action') =>
  new AppError(403, 'forbidden', message);

// Messages raised by our own SQL functions (supabase/migrations). Only these are forwarded;
// any other database text is replaced with a generic message.
const OWN_MESSAGES =
  /^(forbidden|invalid role|invalid status|only owners can invite admins|no registered user with that email|user already has a membership in this organization|no pending invitation|membership not found|you cannot change your own membership|the invited user must accept the invitation|admins can only manage analysts and viewers|an organization must keep at least one active owner|organization not found|authentication required)$/;

interface PostgrestLikeError {
  code?: string;
  message?: string;
  hint?: string | null;
}

/** Map a PostgREST / Postgres error to a sanitized AppError. */
export function fromDbError(err: PostgrestLikeError): AppError {
  // Messages from our SQL functions are safe to show: Phase 1 ones by exact text, later ones by HINT 'ts'.
  const own = err.hint === 'ts' || (err.message !== undefined && OWN_MESSAGES.test(err.message));
  const msg = own ? err.message : undefined;
  switch (err.code) {
    case '40001':
      return new AppError(409, 'version_conflict', msg ?? 'The record was changed concurrently; reload and try again');
    case '23505':
      if (err.message?.includes('threat_reports_live_indicator_uniq')) {
        return new AppError(409, 'duplicate', 'Your organization already has a live report for this indicator');
      }
      break;
  }
  switch (err.code) {
    case '42501':
      return forbidden(msg);
    case 'P0002':
      return new AppError(404, 'not_found', msg ?? 'Resource not found');
    case '23505':
      if (err.message?.includes('organizations_slug_key')) {
        return new AppError(409, 'conflict', 'That organization slug is already taken');
      }
      return new AppError(409, 'conflict', msg ?? 'Conflicts with an existing record');
    case '22023':
    case '23514':
    case '22P02':
    case '23502':
      return new AppError(400, 'invalid_input', msg ?? 'Invalid input');
    case 'PGRST301':
    case 'PGRST302':
    case 'PGRST303':
      return new AppError(401, 'invalid_token', 'Invalid or expired access token');
    default:
      return new AppError(502, 'database_error', 'Database request failed');
  }
}
