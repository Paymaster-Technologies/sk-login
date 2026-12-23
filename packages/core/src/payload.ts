// Who the service is, shared by sign-in (§ 4.5) and data requests (§ 4.6):
// a site (`site=<site>&address=<sk1…>` in the QR; the app derives the
// endpoints `https://<site>/sk/login` and `https://<site>/sk/request` from
// it and names the service by it; `<site>` is a host, optionally followed
// by a path) or an embedded target (`target=<id>`:
// an app whose URL and server address are built into Secret Keeper, such
// as Tetatet). The QR payload query is `v`, `sid`, then the service, then
// flow-specific params such as `kind`. The same id goes to `meta.data.target`
// of every envelope and is checked against the incoming ones.

export const SK_LOGIN_VERSION = 1;

/**
 * The host part of `site` as the app accepts it (lib/services/sk_login.dart):
 * ASCII labels of letters, digits and hyphens, at least one dot, no scheme
 * or port; IP literals and `localhost` are not services. IDN hosts go in
 * punycode.
 */
export const SITE_HOST_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$/;

/**
 * The optional path part of `site`, with its leading slash: segments of
 * letters, digits and `. _ ~ -`, no `.` or `..` segment, no trailing slash,
 * no percent-encoding, no query.
 */
export const SITE_PATH_RE = /^(?:\/(?!\.{1,2}(?:\/|$))[A-Za-z0-9._~-]+)+$/;
/** Longest path part of `site`, the leading slash included. */
export const MAX_SITE_PATH_LENGTH = 64;

/**
 * `site` in the form the app accepts, or `undefined`: a host
 * (`SITE_HOST_RE`, lower-cased), optionally followed by a path
 * (`SITE_PATH_RE`, at most `MAX_SITE_PATH_LENGTH` characters, case kept)
 * for an application that does not own the root of the host:
 * `example.com/my_application`. The endpoints are `https://<site>/sk/login`
 * and `https://<site>/sk/request` (protocol § 4.5).
 */
export function normalizeSite(raw: string): string | undefined {
  const site = raw.trim();
  const slash = site.indexOf('/');
  const host = (slash < 0 ? site : site.slice(0, slash)).toLowerCase();
  const path = slash < 0 ? '' : site.slice(slash);
  if (!SITE_HOST_RE.test(host)) return undefined;
  if (path && (path.length > MAX_SITE_PATH_LENGTH || !SITE_PATH_RE.test(path))) return undefined;
  return host + path;
}

export interface ServiceOptions {
  /** The site (`auth.secretkeeper.net`, or `example.com/my_application` for an
   *  application below the root of its host): goes to the QR with the server
   *  address and to `meta.data.target`. The host is lower-cased; must be in
   *  the form the app accepts (`normalizeSite`). */
  site?: string;
  /** An embedded target id instead of a site: an app that Secret Keeper
   *  knows by name (its URL and server address are built in). */
  target?: string;
  /** Other `meta.data.target` values to accept for a while, e.g. the
   *  embedded id a site had before it moved to `site` (older app builds
   *  still send it). */
  legacyTargets?: string[];
}

/** The resolved service: the id for `meta.data.target`, the QR params, the acceptance check. */
export interface Service {
  /** `site` or `target`: what every envelope's `meta.data.target` must carry. */
  id: string;
  site: string | undefined;
  /** `meta.data.target` of an incoming envelope is for this service. */
  accepts(target: unknown): boolean;
  /** The QR payload query, ready for the link; `address` is the server's
   *  sk1… address (sites only). The site, the commas of a list and the
   *  colon of the service's own type go as they are: nothing in them needs
   *  escaping and the QR stays smaller. */
  query(sid: string, address: string, extra?: Record<string, string>): string;
}

export function resolveService(options: ServiceOptions): Service {
  const given = options.site?.trim() || undefined;
  const target = options.target?.trim() || undefined;
  if (!!given === !!target) {
    throw new Error('sk-login: set exactly one of `site` (the host, optionally with a path) or `target` (an embedded id)');
  }
  const site = given ? normalizeSite(given) : undefined;
  if (given && !site) {
    throw new Error(
      `sk-login: \`site\` must be a bare ASCII host, optionally followed by a path such as /my_application (no scheme, port, query or trailing slash; IDN in punycode), got "${options.site}"`,
    );
  }
  const id = (site ?? target)!;
  const accepted = new Set([id, ...(options.legacyTargets ?? [])]);
  return {
    id,
    site,
    accepts: (t) => typeof t === 'string' && accepted.has(t),
    query(sid, address, extra = {}) {
      const enc = encodeURIComponent;
      const parts = [`v=${SK_LOGIN_VERSION}`, `sid=${enc(sid)}`];
      if (site) parts.push(`site=${site}`, `address=${enc(address)}`);
      else parts.push(`target=${enc(id)}`);
      for (const [key, value] of Object.entries(extra)) parts.push(`${enc(key)}=${enc(value).replace(/%2C/g, ',').replace(/%3A/g, ':')}`);
      return parts.join('&');
    },
  };
}
