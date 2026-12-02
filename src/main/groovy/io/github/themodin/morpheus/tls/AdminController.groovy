package io.github.themodin.morpheus.tls

import io.github.themodin.morpheus.tls.core.ApplianceMatcher
import io.github.themodin.morpheus.tls.core.CertStatus
import io.github.themodin.morpheus.tls.core.CommandRunner
import io.github.themodin.morpheus.tls.core.SetupCheck
import io.github.themodin.morpheus.tls.core.RenewalSettings
import io.github.themodin.morpheus.tls.core.UpdateCheck
import io.github.themodin.morpheus.tls.core.TlsProbe
import com.morpheusdata.core.MorpheusContext
import com.morpheusdata.core.Plugin
import com.morpheusdata.core.data.DataQuery
import com.morpheusdata.model.ComputeServer
import com.morpheusdata.model.Permission
import com.morpheusdata.views.HTMLResponse
import com.morpheusdata.views.HandlebarsRenderer
import com.morpheusdata.views.JsonResponse
import com.morpheusdata.views.Renderer
import com.morpheusdata.views.ViewModel
import com.morpheusdata.web.PluginController
import com.morpheusdata.web.Route
import groovy.json.JsonSlurper
import groovy.util.logging.Slf4j
import java.security.MessageDigest
import java.time.Instant
import java.util.zip.GZIPOutputStream

/** The admin page and its JSON API. All routes need the plugin permission; POSTs also need an XHR header (CSRF). */
@Slf4j
class AdminController implements PluginController {
    Plugin plugin
    MorpheusContext morpheus
    SettingsStore store
    RenewalRunner runner
    private final SetupScript setupScriptSource
    private final SetupRunner setupRunner
    private HandlebarsRenderer renderer
    private volatile Map badgeCache
    private volatile long badgeCachedAt = 0L
    static final long BADGE_TTL_MS = 5 * 60 * 1000L

    AdminController(Plugin plugin, MorpheusContext morpheus, SettingsStore store, RenewalRunner runner) {
        this.plugin = plugin; this.morpheus = morpheus; this.store = store; this.runner = runner
        this.setupScriptSource = new SetupScript(plugin.getClassLoader())
        this.setupRunner = new SetupRunner(morpheus)
    }

    String getCode() { 'tlsAdminController' }
    String getName() { "TLS admin" }
    MorpheusContext getMorpheus() { morpheus }

    List<Route> getRoutes() {
        Permission p = Permission.build('tlsApplianceCert', 'full')
        Permission ps = Permission.build('tlsApplianceSetup', 'full')
        [Route.build('/tls/admin', 'admin', p),
         Route.build('/tls/api/status', 'status', p),
         Route.build('/tls/api/badge', 'badge', p),
         Route.build('/tls/api/setup', 'setup', p),
         Route.build('/tls/api/setup/servers', 'setupServers', ps),
         Route.build('/tls/api/setup/run', 'setupRun', ps),
         Route.build('/tls/api/update', 'update', p),
         Route.build('/tls/api/settings', 'settings', p),
         Route.build('/tls/api/run', 'run', p)]
    }

    private Renderer<?> getRenderer() {
        if (renderer == null) {
            renderer = new HandlebarsRenderer('renderer', plugin.getClassLoader())
            renderer.registerAssetHelper(plugin.getName())
            renderer.registerNonceHelper(morpheus.getWebRequest())
        }
        return renderer
    }

    def admin(ViewModel<Object> model) {
        def denied = guard(model)
        if (denied != null) return denied
        getRenderer().renderTemplate('hbs/admin', model)
    }

    def status(ViewModel<Map> model) {
        def denied = guard(model)
        if (denied != null) return denied
        Map<String, String> m = store.load()
        RenewalSettings s = store.toRenewalSettings(m, true, false)
        Map cert = CertStatus.collect(s, Instant.now(), CertStatus.tlsProber())
        JsonResponse.of([cert: cert, settings: SettingsStore.masked(m), running: runner.running,
                         current: runner.running ? runner.current : null, last: runner.lastRun()])
    }

    /**
     * Footer badge data. Shown on every page, so it must be cheap: a cached summary (5 minutes) and a short TLS
     * probe timeout, instead of the full status call.
     */
    def badge(ViewModel<Map> model) {
        def denied = guard(model)
        if (denied != null) return denied
        long now = System.currentTimeMillis()
        Map cached = badgeCache
        if (cached == null || now - badgeCachedAt > BADGE_TTL_MS) {
            RenewalSettings s = store.toRenewalSettings(store.load(), true, false)
            Map full = CertStatus.collect(s, Instant.now(), { RenewalSettings x ->
                TlsProbe.fetchLeaf(x.verifyHost, x.verifyPort, x.primaryDomain(), 3000) } as CertStatus.Prober)
            Map last = runner.lastRun()
            cached = [state: full.state, daysRemaining: full.daysRemaining,
                      lastRunFailed: last != null && last.success == false]
            badgeCache = cached
            badgeCachedAt = now
        }
        Map upd = updateInfo()   // cached for a day; null when switched off
        JsonResponse.of(cached + [updateAvailable: upd?.updateAvailable == true, latestVersion: upd?.updateAvailable == true ? upd.latest : null])
    }

    /**
     * One-time root-side setup: checklist (what the plugin can see as the unprivileged app user) plus a one-line
     * command that carries the whole setup script. The script itself is only included with ?script=1.
     */
    def setup(ViewModel<Map> model) {
        def denied = guard(model)
        if (denied != null) return denied
        RenewalSettings s = store.toRenewalSettings(store.load(), true, false)
        List<Map<String, Object>> checks = SetupCheck.run(new CommandRunner.Local(), s.helperPath, s.nginxConfPath,
                s.certPath, s.keyPath)
        boolean ready = SetupCheck.ready(checks)
        Map out = [ready: ready, checks: checks]
        String script = setupScriptSource.script
        if (script != null) {
            out.sha256 = setupScriptSource.sha256
            out.command = setupScriptSource.command('install')
            out.uninstallCommand = setupScriptSource.command('uninstall')
            out.scriptBytes = setupScriptSource.size
            if (model.request?.getParameter('script') == '1') out.script = script
        }
        JsonResponse.of(out)
    }

    private final Map<Long, List> candidateCache = new java.util.concurrent.ConcurrentHashMap<Long, List>()
    static final long CANDIDATE_TTL_MS = 30 * 1000L

    /** Managed Linux servers with an agent, best match for "this appliance" first. Cached for a short time per account. */
    private List<ApplianceMatcher.Candidate> serverCandidates(ViewModel model) {
        Long accountId = model.user?.account?.id
        List cached = candidateCache.get(accountId)
        if (cached != null && System.currentTimeMillis() - (cached[0] as long) < CANDIDATE_TTL_MS) return cached[1] as List
        long t0 = System.currentTimeMillis()
        List<ComputeServer> all
        try {
            all = morpheus.services.computeServer.list(new DataQuery().withFilter('account.id', accountId)
                    .withFilter('agentInstalled', true))
        } catch (Throwable t) {
            log.debug('Filtered server query failed ({}), listing all', t.toString())
            all = morpheus.services.computeServer.list(new DataQuery().withFilter('account.id', accountId))
        }
        List<ApplianceMatcher.Candidate> out = []
        all.each { ComputeServer s ->
            if (s.agentInstalled != true || (s.osType != null && s.osType != 'linux')) return
            // only plain columns here: associations (interfaces, OS) would cost one extra query per server
            Set<String> ips = new LinkedHashSet<String>()
            [s.internalIp, s.externalIp, s.sshHost].each { if (it) ips << it.toString() }
            out << new ApplianceMatcher.Candidate(s.id as long, s.name, s.hostname ?: s.name, ips as List, true,
                    s.osType, s.status)
        }
        List<ApplianceMatcher.Candidate> ranked = ApplianceMatcher.rank(out, ApplianceMatcher.localAddresses(), ApplianceMatcher.localHostName())
        candidateCache.put(accountId, [System.currentTimeMillis(), ranked])
        log.info('Setup server list: {} servers in {} ms', ranked.size(), System.currentTimeMillis() - t0)
        return ranked
    }

    /** Dropdown data for "run the setup through Morpheus". */
    def setupServers(ViewModel<Map> model) {
        def denied = guard(model)
        if (denied != null) return denied
        try {
            List<ApplianceMatcher.Candidate> ranked = serverCandidates(model)
            ApplianceMatcher.Candidate rec = ApplianceMatcher.recommended(ranked)
            JsonResponse.of([servers: ranked.collect { c -> [id: c.id, name: c.name, ips: c.ips, os: c.os, status: c.status,
                                                              score: c.score, reason: c.reason] },
                             recommendedId: rec?.id, localAddresses: ApplianceMatcher.localAddresses() as List])
        } catch (Throwable t) {
            log.warn('Could not list servers: {}', t.toString())
            return error('Could not list the managed servers: ' + t.message, 500)
        }
    }

    /** GET: progress of the current/last run. POST {serverId, mode: install|dry-run}: start a run. */
    def setupRun(ViewModel<Map> model) {
        def denied = guard(model)
        if (denied != null) return denied
        if (!isPost(model)) return JsonResponse.of(setupRunner.state)
        if (!xhr(model)) return forbidden()
        Map body = readBody(model)
        String mode = body.mode?.toString() ?: 'install'
        if (!(mode in ['install', 'dry-run'])) return error('mode must be install or dry-run')
        Long serverId = body.serverId?.toString()?.isLong() ? body.serverId.toString().toLong() : null
        if (serverId == null) return error('serverId is required')
        ComputeServer server = morpheus.services.computeServer.get(serverId)
        if (server == null || server.account?.id != model.user?.account?.id || server.agentInstalled != true ||
                (server.osType != null && server.osType != 'linux')) {
            return error('That server is not a managed Linux server with an agent')
        }
        String command = setupScriptSource.command(mode == 'dry-run' ? 'install --dry-run' : 'install')
        if (command == null) return error('The setup script is not part of this build')
        boolean started = setupRunner.start(server, command, mode, model.user?.username ?: '?')
        JsonResponse.of([started: started, message: started ? 'Started' : 'A setup run is already in progress'])
    }

    static final long UPDATE_TTL_MS = 24L * 60 * 60 * 1000
    static final long UPDATE_RETRY_MS = 60L * 60 * 1000
    private volatile Map updateCache
    private volatile long updateCachedAt = 0L

    /** The plugin's own version, stamped into version.txt at build time (null in tests / unstamped builds). */
    static String pluginVersion() {
        try {
            String v = AdminController.class.getResourceAsStream('/version.txt')?.getText('UTF-8')?.trim()
            return v && !v.startsWith('@') ? v : null
        } catch (Throwable ignored) { return null }
    }

    /** Is a newer release published? Cached for a day (an hour after a failure); switched off by the updateCheck setting. */
    def update(ViewModel<Map> model) {
        def denied = guard(model)
        if (denied != null) return denied
        Map info = updateInfo()
        JsonResponse.of(info == null ? [enabled: false, current: pluginVersion()] : [enabled: true] + info)
    }

    /** The cached release lookup, or null when the update check is switched off. */
    private Map updateInfo() {
        if (store.load().updateCheck == 'false') return null
        long now = System.currentTimeMillis()
        Map cached = updateCache
        long ttl = (cached != null && cached.error) ? UPDATE_RETRY_MS : UPDATE_TTL_MS
        if (cached == null || now - updateCachedAt > ttl) {
            cached = UpdateCheck.check(pluginVersion(), UpdateCheck.DEFAULT_URL, 5000)
            cached.checkedAt = java.time.Instant.now().toString()
            updateCache = cached
            updateCachedAt = now
        }
        return cached
    }

    def settings(ViewModel<Map> model) {
        def denied = guard(model)
        if (denied != null) return denied
        if (!isPost(model)) return JsonResponse.of(SettingsStore.masked(store.load()))
        if (!xhr(model)) return forbidden()
        Map body = readBody(model)
        Map<String, String> saved
        try {
            saved = store.save(body)
        } catch (SettingsStore.SettingsUnavailableException e) {
            return error(e.message, 409)
        }
        badgeCache = null
        try {
            store.toRenewalSettings(saved, true, false).validate()
        } catch (IllegalArgumentException e) {
            return JsonResponse.of([saved: true, warning: e.message, settings: SettingsStore.masked(saved)])
        }
        JsonResponse.of([saved: true, settings: SettingsStore.masked(saved)])
    }

    def run(ViewModel<Map> model) {
        def denied = guard(model)
        if (denied != null) return denied
        if (!isPost(model) || !xhr(model)) return forbidden()
        String mode = readBody(model).mode?.toString()
        if (!(mode in ['check', 'renew', 'force'])) {
            return error('mode must be check, renew or force')
        }
        try {
            // fail early, with a readable message, instead of inside the background thread
            store.toRenewalSettings(store.load(), mode == 'check', mode == 'force').validate()
        } catch (IllegalArgumentException e) {
            return error('Invalid settings: ' + e.message)
        }
        if (mode != 'check') {
            RenewalSettings rs = store.toRenewalSettings(store.load(), false, false)
            List<Map<String, Object>> sc = SetupCheck.run(new CommandRunner.Local(), rs.helperPath, rs.nginxConfPath, rs.certPath, rs.keyPath)
            if (!SetupCheck.ready(sc)) {
                return error('Setup is not complete - see the setup checklist at the top of the page')
            }
        }
        badgeCache = null
        boolean started = runner.start(mode, 'manual:' + (model.user?.username ?: '?'))
        JsonResponse.of([started: started, running: runner.running, message: started ? 'Started' : 'A run is already in progress'])
    }

    // ---- helpers -------------------------------------------------------------------------

    /**
     * Only the master tenant may use the plugin: the settings and the certificate are appliance-wide. A request from
     * another tenant is refused; a master-tenant request pins the store to the master account and remembers the user
     * (Cypher writes are checked against a user).
     * @return null when allowed, otherwise the response to send
     */
    private def guard(ViewModel model) {
        def account = model.user?.account
        if (!SettingsStore.isMasterTenant(account)) {
            log.warn('Refused a request from tenant {}: the TLS plugin is limited to the master tenant', account?.id)
            return error('This plugin is only available to the master tenant', 403)
        }
        store.accountId = account.id
        store.user = model.user
        return null
    }

    private static boolean isPost(ViewModel model) { 'POST'.equalsIgnoreCase(model.request?.method?.toString()) }

    /** A cross-site form cannot set custom headers, so this blocks CSRF. */
    private static boolean xhr(ViewModel model) { 'XMLHttpRequest' == model.request?.getHeader('X-Requested-With') }

    /**
     * Morpheus parses the request before the route runs: depending on the content type the payload is in
     * model.object, in the request parameters, or (rarely) still readable from the stream. Try them in order.
     */
    private static Map readBody(ViewModel model) {
        try {
            if (model.object instanceof Map && !((Map) model.object).isEmpty()) {
                return new LinkedHashMap((Map) model.object)
            }
            Map<String, String[]> params = model.request?.parameterMap
            if (params && !params.isEmpty()) {
                return params.collectEntries { k, v -> [k, v.length > 0 ? v[0] : ''] }
            }
            String text = model.request?.reader?.text
            Object parsed = text ? new JsonSlurper().parseText(text) : [:]
            return parsed instanceof Map ? (Map) parsed : [:]
        } catch (Throwable t) {
            log.warn('Could not read request body: {}', t.toString())
            return [:]
        }
    }

    private static JsonResponse forbidden() { error('Forbidden', 403) }

    private static JsonResponse error(String msg, int status = 400) {
        JsonResponse r = JsonResponse.of([error: msg]) as JsonResponse
        r.status = status
        return r
    }
}
