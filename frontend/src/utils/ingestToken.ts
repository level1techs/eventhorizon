/**
 * What the helper pages say about the ingest token.
 *
 * The helper routes report, for the selected forwarder:
 * - `token_required`: the collector requires an ingest token and this
 *   forwarder posts to the ingest endpoint (never for native WEF);
 * - `token_delivery`: "file" when the script reads the token from an
 *   `ingest.token` file (the Windows forwarders and the laptop script), or
 *   "embedded" when the token is written into the script (Linux). Older
 *   collectors do not send it; they embed the token;
 * - `token`: the token itself, only for a signed-in caller.
 *
 * A required token without `token` therefore means the caller is signed out.
 */

export interface HelperTokenFields {
  token?: string | null
  token_required?: boolean | null
  token_delivery?: string | null
}

export interface IngestTokenView {
  state: 'not-required' | 'signed-in' | 'signed-out'
  /** Plain-language status for the operator. */
  text: string
  /** The token to offer as an ingest.token download; '' for none. */
  downloadToken: string
  /** The script would lack a token it needs (embedded delivery, signed out). */
  blockScriptDownload: boolean
}

export function ingestTokenView(fields: HelperTokenFields): IngestTokenView {
  const token = fields.token || ''
  if (!fields.token_required && !token) {
    return {
      state: 'not-required',
      text: 'No ingest token required',
      downloadToken: '',
      blockScriptDownload: false,
    }
  }
  if (fields.token_delivery === 'file') {
    // The script holds no secret; it stops with a clear message when the
    // token file is missing, so its download stays available either way.
    return token
      ? {
          state: 'signed-in',
          text:
            'Save ingest.token next to the script, or pass -IngestTokenFile <path>. ' +
            'The script moves it into a protected folder.',
          downloadToken: token,
          blockScriptDownload: false,
        }
      : {
          state: 'signed-out',
          text: 'This collector requires an ingest token: sign in to download ingest.token',
          downloadToken: '',
          blockScriptDownload: false,
        }
  }
  return token
    ? {
        state: 'signed-in',
        text: 'Included in the generated script. Delete the script after use.',
        downloadToken: '',
        blockScriptDownload: false,
      }
    : {
        state: 'signed-out',
        text: 'Sign in to include the ingest token',
        downloadToken: '',
        blockScriptDownload: true,
      }
}
