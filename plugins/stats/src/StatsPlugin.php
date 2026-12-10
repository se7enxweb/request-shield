<?php
/**
 * This file is part of cjw-network/request-shield.
 *
 * @copyright Copyright (C) 2026 JAC Systeme GmbH, CJW Network
 * @license MIT, see LICENSE
 */

declare(strict_types=1);

namespace CjwNetwork\RequestShield\Stats;

use CjwNetwork\RequestShield\Decision;
use CjwNetwork\RequestShield\Log;
use CjwNetwork\RequestShield\Plugin;
use CjwNetwork\RequestShield\Request;
use CjwNetwork\RequestShield\Routes;
use CjwNetwork\RequestShield\RuleCounts;
use CjwNetwork\RequestShield\Seen;
use CjwNetwork\RequestShield\Settings;
use CjwNetwork\RequestShield\Shield;

/**
 * The statistics, as a plugin of the shield (proposal 0023): counts what the
 * shield decided per hour -- actions, rules, answers, known crawlers and their
 * pages, bot families, pages not found and their links, sitemaps, page views,
 * what was stopped where -- and writes the per-crawler logs (set crawler-log).
 *
 * Registered by `set stats on` (or `set crawler-log …`) on its own
 * (StatsExtension::plugins()); what it counts is set with the `stats` words
 * of the rule file, compiled into ext.stats (StatsExtension). A request the shield
 * answered itself is counted at once; one the site answers, when it has ended
 * (with the site's status).
 */
final class StatsPlugin implements Plugin, RuleCounts
{
    /** What the shield did to a page it stopped, as the statistics call it. */
    private const BLOCKED = [Decision::REJECT => 'refused', Decision::CHALLENGE => 'checked', Decision::THROTTLE => 'throttled'];

    private ?Stats $stats = null;

    /** @var list<string> the keys of a request that goes on to the site, counted when it ends */
    private array $pending = [];

    /** @var array{enabled: bool, parts: list<string>, hours: int, days: int, months: int, flush: int, depth: int, slow: int, path: string, hosts: list<string>, skip: list<string>, crawlerLog: array{dir: ?string, kinds: list<string>, days: int, query: bool}} the statistics' settings (ext.stats) */
    private array $o;

    /**
     * @param ?\Closure(): float $clock what "now" is for part times (microtime(true) when none): the tests give
     *        a fixed one, so the time a request took is the one they set, not that plus the time the test machine took
     */
    public function __construct(private Settings $settings, private ?\Closure $clock = null)
    {
        $this->o = StatsExtension::of($settings);
    }

    /** Now, in seconds, for part times. */
    private function clock(): float
    {
        return $this->clock === null ? microtime(true) : ($this->clock)();
    }

    public function decided(Request $request, Decision $decision, ?string $rule, Seen $seen, float $now, bool $continues, ?Decision $would = null): void
    {
        $s = $this->settings;
        $o = $this->o;
        // stats-skip: a path that is no page of the site (a map proxy's tiles) -- not counted when it
        // passes; refused or checked, it still is (an attack there stays visible).
        // The dashboard's own pages (the statistics, the live view's feed every few
        // seconds): looking at the numbers must not change them. Two stripos first:
        // only a path under dashboard-path or stats-path asks the registry.
        $path = $request->matchPath();
        if ($decision->passes() && $would === null && (($o['skip'] !== [] && self::skipped($o['skip'], $path))
            || ((stripos($path, $s->dashboardPath) !== false || stripos($path, $o['path']) !== false) && Routes::match($s, $path) !== null))) {
            $this->waiting = false;
            return;
        }
        $parts = $o['enabled'] ? $o['parts'] : [];
        $keys = [];
        if (in_array('requests', $parts, true)) {
            $keys[] = 'a:' . $decision->action;
            if ($decision->action !== Decision::ALLOW && $rule !== null) {
                $keys[] = 'r:' . str_replace(' ', '_', $rule);
            }
            if ($would !== null) {
                $keys[] = 'm:' . $would->action;
            }
        }
        $crawling = in_array('crawlers', $parts, true);
        $paging = in_array('pages', $parts, true);
        // A crawler is looked at only for its statistics, the pages' visitors or its log.
        $log = $o['crawlerLog'];
        $id = !$crawling && !$paging && $log['dir'] === null ? null : $seen->crawler();
        $who = 'people';
        if ($id !== null) {
            $verified = $seen->verified();
            $who = $verified ? 'crawlers' : 'bots';
            if ($crawling) {
                $keys[] = "c:$id:seen";
                $keys[] = "c:$id:" . ($verified ? 'verified' : 'claimed');
            }
            if ($verified && $crawling) {
                $keys[] = "c:$id:" . [Decision::ALLOW => 'allowed', Decision::ALLOW_UNCACHED => 'allowed', Decision::CHALLENGE => 'checked',
                    Decision::THROTTLE => 'throttled', Decision::REJECT => 'refused'][$decision->action];
                if ($request->path === '/robots.txt') {
                    $keys[] = "c:$id:robots";
                }
                // The page, without its query; spaces and the like escaped (a key is one word).
                $keys[] = "p:$id:" . self::word($request->path);
                $keys[] = "l:$id|" . (int) $now . '|' . $request->clientIp;
                if (self::isSitemap($request->path)) {
                    // Which crawler read which sitemap, and when last: does it see the new content?
                    $keys[] = 'smc:' . self::word($request->path) . "|$id";
                    $keys[] = 'l:sitemap:' . self::word($request->path) . "@$id|" . (int) $now . '|-';
                }
            }
            if ($log['dir'] !== null && ($log['kinds'] === [] || in_array($seen->crawlerKind(), $log['kinds'], true))) {
                // A verified crawler's address is its operator's: in full. One that
                // only claims the name may be a person: as the log keeps addresses.
                Log::append($log['dir'] . '/' . $id . '/' . date('Y-m-d', (int) $now) . '.log',
                    Log::line($s, $request, $verified ? $decision : $decision->claiming($id), $rule, $now, false, $verified ? $request->clientIp : null, $log['query']),
                    $s->logMaxSize);
            }
        } elseif (in_array('bots', $parts, true) || $paging) {
            $family = $seen->botFamily();
            if ($family !== null) {
                $who = 'bots';
                if (in_array('bots', $parts, true)) {
                    $keys[] = 'o:' . $family;
                }
            }
        }
        // A page the shield stopped: which, and how (refused, checked, told to
        // wait) -- whoever asked. Its query left out, as for page views.
        if ($paging && isset(self::BLOCKED[$decision->action])) {
            $keys[] = 'pb:' . self::BLOCKED[$decision->action] . '|' . self::word($request->path);
        }
        // A form sent (proposal 0028): which, from which page, how it ended. Never what was typed.
        $this->formOut = null;
        $forms = in_array('forms', $parts, true);
        if ($forms && isset(self::FORM_METHODS[$request->method]) && !self::isApi($s, $request)) {
            $area = self::backendOf($s, $request->matchPath());
            if ($area !== null) {
                // The editors' area: one entry per area, not per address.
                $keys[] = 'fb:' . self::word($area);
                $out = 'fbo:' . self::word($area) . '|';
            } else {
                $form = self::word($request->path);
                $keys[] = 'f:' . $form;
                $keys[] = 'ff:' . $form . '|' . self::sentFrom($s, $request);
                $out = 'fo:' . $form . '|';
            }
            if (isset(self::BLOCKED[$decision->action])) {
                $keys[] = $out . ($decision->reason === 'cross-site' ? 'cross-site' : self::BLOCKED[$decision->action]);
            } else {
                $this->formOut = $out;                  // saved or an error: the site's answer, when it has ended
            }
        }
        if (!$o['enabled']) {
            return;
        }
        $stats = $this->stats;
        if ($stats === null) {
            // stats-hosts: the website's own statistics (a name the rules do not know: "other").
            $site = Stats::siteOf($s, $seen->host());
            $stats = $this->stats = Stats::of($s, $site);
            if ($site !== null) {
                self::tendOthers($s, $site, $now);
            }
        }
        $requests = in_array('requests', $parts, true);
        if ($requests && $who === 'people') {
            $stats->minute($now);           // "now" on the visitors page: one APCu counter a minute
        }
        $timing = in_array('times', $parts, true);
        if (!$continues || (!$requests && !in_array('not-found', $parts, true) && !$crawling && !$paging && $this->formOut === null && !$timing)) {
            if ($requests) {
                $keys[] = 's:' . $decision->status;          // the shield answered itself
            }
            if ($crawling && self::isSitemap($request->path)) {
                $keys[] = 'sm:' . self::word($request->path) . '|' . $decision->status;
            }
            if ($keys !== []) {
                $stats->count($keys, $now);
            }
            $this->pending = [];
            return;
        }
        // Goes on to the site: counted when it ends, with the status the site answered.
        $this->pending = $keys;
        $this->who = $who;
        $this->waiting = true;
        // times (0046): the shield's own share ends here -- its decision is made.
        $this->decidedAt = $timing ? $this->clock() : 0.0;
    }

    /** @var float when the shield had decided a request that goes on to the site (part times); 0: not timed */
    private float $decidedAt = 0.0;

    /** @var int the hour (since 1970) this process last tended the other websites' statistics */
    private static int $tended = -1;

    /**
     * Once per process and hour: the websites this request does not count in
     * have their finished hour rolled up and APCu written out too -- a quiet
     * website would otherwise wait for its next visitor.
     */
    private static function tendOthers(Settings $s, string $site, float $now): void
    {
        $hour = intdiv((int) $now, 3600);
        if (self::$tended === $hour) {
            return;
        }
        self::$tended = $hour;
        foreach (array_merge(StatsExtension::of($s)['hosts'], [Stats::OTHER]) as $name) {
            if ($name !== $site) {
                Stats::of($s, $name)->tend($now);
            }
        }
    }

    private string $who = 'people';

    /** @var ?string the key a form's outcome is counted under ("fo:/kontakt|", "fbo:/admin/**|"), when the site answers it */
    private ?string $formOut = null;

    /** The methods that send a form. */
    private const FORM_METHODS = ['POST' => true, 'PUT' => true, 'PATCH' => true, 'DELETE' => true];

    /** Whether a request goes to the site's API (api-path): counted as now, not as a form. */
    private static function isApi(Settings $s, Request $request): bool
    {
        foreach ($s->challenge->apiPaths as $p) {
            if (@preg_match($p, $request->matchPath()) === 1) {
                return true;
            }
        }
        return false;
    }

    /** The editors' area a path is in (backend <paths>), as written: "/admin/**"; null outside. */
    private static function backendOf(Settings $s, string $path): ?string
    {
        foreach ($s->backend as $p) {
            if (@preg_match($p, $path) === 1) {
                return $s->origin('written', $p) ?? $p;
            }
        }
        return null;
    }

    /**
     * Where a form was sent from, as a word: the path of the website's own page
     * (the Referer's, without its query), "@<host>" for another website (its
     * host only), "=" for this website without the page (an Origin, no Referer),
     * "-" when the browser does not say.
     */
    private static function sentFrom(Settings $s, Request $request): string
    {
        $ref = trim((string) $request->header('referer'));
        $origin = trim((string) $request->header('origin'));
        $source = $ref !== '' ? $ref : ($origin !== '' && $origin !== 'null' ? $origin : '');
        if ($source === '') {
            return '-';
        }
        $host = parse_url($source, PHP_URL_HOST);
        $host = is_string($host) ? rtrim(strtolower($host), '.') : '';
        $own = Shield::ownNames($s);
        $mine = $host !== '' && ($own === [] ? $host === $request->host : self::named($host, $own));
        if (!$mine) {
            return '@' . ($host === '' ? '?' : self::word($host));
        }
        if ($ref === '') {
            return '=';                                 // this website (its Origin), the page not said
        }
        $path = parse_url($ref, PHP_URL_PATH);
        return is_string($path) && $path !== '' ? self::word($path) : '/';
    }

    /** @param list<string> $names */
    private static function named(string $host, array $names): bool
    {
        foreach ($names as $name) {
            if ($name === $host || (strncmp($name, '*.', 2) === 0 && strlen($host) > strlen($name) - 1 && substr($host, 1 - strlen($name)) === substr($name, 1)
                && strpos(substr($host, 0, 1 - strlen($name)), '.') === false)) {
                return true;
            }
        }
        return false;
    }

    private bool $waiting = false;

    public function ended(Request $request, int $status, array $headers, Seen $seen, float $now): void
    {
        if (!$this->waiting || $this->stats === null) {
            return;
        }
        $this->waiting = false;
        $parts = $this->o['parts'];
        $keys = $this->pending;
        $viewed = null;                 // "<who>|<path>" of a page view: its time is counted too (0046 step 2)
        if ($status > 0) {
            $requests = in_array('requests', $parts, true);
            $missing = in_array('not-found', $parts, true);
            $crawling = in_array('crawlers', $parts, true);
            foreach (self::statusKeys($request, $status) as $k) {
                if (strncmp($k, 'sm:', 3) === 0 ? $crawling : (strncmp($k, 's:', 2) === 0 ? $requests : $missing)) {
                    $keys[] = $k;
                }
            }
            // A form: saved (2xx, 3xx: the usual redirect after saving) or an error (4xx, 5xx).
            if ($this->formOut !== null) {
                $keys[] = $this->formOut . ($status < 400 ? 'saved' : 'error');
            }
            // A page view: GET, 200, HTML -- counted by who came.
            if (in_array('pages', $parts, true) && $status === 200 && $request->method === 'GET' && self::isHtml($headers)) {
                $viewed = $this->who . '|' . self::word($request->path);
                $keys[] = 'pg:' . $viewed;
                // Its first folders too (stats-depth, 2: /news/, /news/2026/): how many views a subtree got, exactly.
                foreach (self::folders($request->path, $this->o['depth']) as $folder) {
                    $keys[] = 'pd:' . $this->who . '|' . self::word($folder);
                }
            }
        }
        $amounts = [];
        if ($this->decidedAt > 0.0) {
            // How long the site took (0046): from the web server's start of the request to here -- the
            // site's main script is done; its own shutdown work comes after (it registered later).
            $end = $this->clock();
            $start = is_numeric($_SERVER['REQUEST_TIME_FLOAT'] ?? null) ? (float) $_SERVER['REQUEST_TIME_FLOAT'] : $now;
            $us = max(0, (int) round(($end - $start) * 1e6));
            [$cache, $why] = self::cacheKind($status, $headers, $this->settings);
            $keys[] = 'rt:' . $this->who . '|' . $cache . '|' . Stats::band($us);
            $amounts['rs:' . $this->who . '|' . $cache] = $us;
            $amounts['rq:shield'] = max(0, (int) round(($this->decidedAt - $now) * 1e6));
            if ($why !== null) {
                $keys[] = 'rn:' . $why;
            }
            // A page view's time (step 2): its band, its sum, whether it came from the cache --
            // after its "pg:" key, so the same pages are kept (Stats::count()).
            if ($viewed !== null) {
                $keys[] = 'pt:' . $viewed . '|' . Stats::band($us);
                $amounts['ps:' . $viewed] = $us;
                if ($cache === 'hit') {
                    $keys[] = 'pc:' . $viewed;
                }
            }
            $slow = $this->o['slow'];
            if ($slow > 0 && $us >= $slow * 1000000) {
                // The slow log: which page, how slow, how much memory -- no address, no query.
                $this->stats->slow(gmdate('Y-m-d\TH:i:s\Z', (int) $end) . ' ' . self::word($request->method) . ' ' . self::word($request->path) . ' ' . $status
                    . ' ' . intdiv($us, 1000) . 'ms ' . number_format(memory_get_peak_usage() / 1048576, 1, '.', '') . 'MB ' . $cache . ' ' . $this->who,
                    $end, $this->settings->logMaxSize);
            }
            $this->decidedAt = 0.0;
        }
        if ($keys !== [] || $amounts !== []) {
            $this->stats->count($keys, $now, $amounts);
        }
    }

    /**
     * What the HTTP cache did with a request (0046), from the header it sets:
     * "hit" (answered from it), "miss" (asked the site, the answer may be
     * kept), "nostore" (asked the site, the answer may not be kept -- and why,
     * CachePlugin::refusal(); "miss; role": a role's page -- its Cache-Control is
     * the shield's then, so only what refuses any page counts: a role's page
     * the site sent private, with only a Vary on the hash, counts as a miss), "past" (no cache asked: off, not cacheable, not
     * anonymous, a POST).
     *
     * @param list<string> $headers headers_list()
     * @param ?Settings $s the settings, for the cache's own ttl (http-cache-ttl 0: nothing is kept without a max-age)
     * @return array{0: string, 1: ?string} the kind, and why a miss is not kept
     */
    public static function cacheKind(int $status, array $headers, ?Settings $s = null): array
    {
        $app = null;
        foreach ($headers as $h) {
            if (strncasecmp($h, 'x-exp-cache:', 12) === 0) {
                $app = strtoupper(trim(substr($h, 12)));      // Exponential 6's own HTTP cache (exphttpcache, 0048)
            }
            if (strncasecmp($h, 'x-rs-cache:', 11) !== 0) {
                continue;
            }
            $v = strtolower(trim(substr($h, 11)));
            if ($v === 'hit') {
                return ['hit', null];
            }
            if ($v === 'miss' || $v === 'miss; role') {
                // The header comes from the cache plugin: its rule says whether the answer may be kept.
                if (!class_exists(\CjwNetwork\RequestShield\Cache\CachePlugin::class)) {
                    return ['miss', null];
                }
                $ttl = $s !== null ? \CjwNetwork\RequestShield\Cache\CacheExtension::of($s)['ttl'] : 1;
                // A role's page (miss; role): its private, no-cache is the cache's own -- what the site sent was
                // checked when it was kept; only what refuses any page counts here.
                $why = \CjwNetwork\RequestShield\Cache\CachePlugin::refusal($status, $headers, $ttl, $v === 'miss; role');
                return $why === null ? ['miss', null] : ['nostore', $why];
            }
        }
        if ($app !== null) {
            // The application's cache (X-Exp-Cache: HIT | STALE | MISS (reason) | BYPASS (reason)): its hits and misses
            // count as the shield's would -- a stale page came from the cache too; a bypass is a page it may not keep.
            if (strncmp($app, 'HIT', 3) === 0 || strncmp($app, 'STALE', 5) === 0) {
                return ['hit', null];
            }
            if (strncmp($app, 'MISS', 4) === 0) {
                return in_array($status, [200, 301, 308], true) ? ['miss', null] : ['nostore', 'status'];     // as the shield's: an error page is not kept
            }
            if (strncmp($app, 'BYPASS', 6) === 0) {
                return ['nostore', 'app-bypass'];
            }
        }
        return ['past', null];
    }

    /** @param list<string> $patterns */
    private static function skipped(array $patterns, string $path): bool
    {
        foreach ($patterns as $p) {
            if (@preg_match($p, $path) === 1) {
                return true;
            }
        }
        return false;
    }

    /** A path as one word of a counter's name: spaces, "*" (a count in the file store) and the like escaped. */
    private static function word(string $v): string
    {
        return substr((string) preg_replace_callback('/[^\x21-\x29\x2b-\x7b\x7d\x7e]/', static fn (array $m): string => rawurlencode($m[0]), $v), 0, 200);
    }

    /**
     * The first folders of a path, $depth of them: /news/2026/10/x -> /news/,
     * /news/2026/ (2); /news/ -> /news/ (its own page belongs to it).
     *
     * @return list<string>
     */
    public static function folders(string $path, int $depth = 2): array
    {
        $parts = explode('/', trim($path, '/'));
        if (substr($path, -1) !== '/') {
            array_pop($parts);                  // the page itself; a folder's own page (/news/) belongs to it
        }
        $out = [];
        $prefix = '/';
        foreach (array_slice($parts, 0, $depth) as $part) {
            if ($part === '') {
                break;
            }
            $prefix .= $part . '/';
            $out[] = $prefix;
        }
        return $out;
    }

    /**
     * Whether the answer is a page: its Content-Type is HTML, or none was set
     * (PHP's default is text/html).
     *
     * @param list<string> $headers headers_list()
     */
    public static function isHtml(array $headers): bool
    {
        foreach ($headers as $h) {
            if (strncasecmp($h, 'content-type:', 13) === 0) {
                return stripos($h, 'text/html') !== false || stripos($h, 'application/xhtml') !== false;
            }
        }
        return true;
    }

    /** sitemap.xml, sitemap_index.xml, sitemap-news.xml, …, also .gz, in any folder. */
    public static function isSitemap(string $path): bool
    {
        return preg_match('~(?:^|/)sitemap[\w.-]*\.xml(?:\.gz)?$~i', $path) === 1;
    }

    /**
     * The status the site answered; for a page it did not find (404, 410),
     * the page and where a link to it was: a page of the site itself (a broken
     * link to fix), or the other site's host -- never a whole foreign URL.
     *
     * @return list<string>
     */
    public static function statusKeys(Request $request, int $status): array
    {
        $keys = ['s:' . $status];
        if (self::isSitemap($request->path)) {
            $keys[] = 'sm:' . self::word($request->path) . '|' . $status;     // which sitemaps exist: 200, 404
        }
        if ($status !== 404 && $status !== 410) {
            return $keys;
        }
        $path = self::word($request->path);
        $keys[] = 'n:' . $path;
        $ref = (string) $request->header('referer');
        $parts = $ref === '' ? false : parse_url($ref);
        if (is_array($parts) && isset($parts['host'])) {
            $own = strcasecmp($parts['host'], $request->host) === 0;
            $keys[] = 'nr:' . $path . '|' . ($own ? self::word($parts['path'] ?? '/') : self::word(strtolower($parts['host'])));
        }
        return $keys;
    }

    /** How often each rule decided (RuleCounts, 0031 B.8): from the counters, when they are kept. */
    public function ruleCounts(int $days, float $now): array
    {
        if (!$this->o['enabled']) {
            return [];
        }
        /** @var array<string, int> $rules */
        $rules = Report\StatsReport::build($this->settings, null, $days, (int) $now)['rules'];
        return $rules;
    }

    /** What the known crawlers did (RuleCounts): from the counters, when they are kept. */
    public function crawlerCounts(int $days, float $now): ?array
    {
        if (!$this->o['enabled']) {
            return null;
        }
        /** @var array<string, array{kind: string, policy: string, name: string, seen: int, verified: int, claimed: int, allowed: int, checked: int, refused: int, throttled: int, robots: int, pages: array<string, int>, last: array{0: int, 1: string}|null}> $crawlers */
        $crawlers = Report\StatsReport::build($this->settings, null, $days, (int) $now)['crawlers'];
        return $crawlers;
    }
}
