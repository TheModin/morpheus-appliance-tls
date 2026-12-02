package io.github.themodin.morpheus.tls.core;

import org.shredzone.acme4j.toolbox.JSON;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * "Is a newer release available?" - a single read-only GET of the public GitHub releases list. It never downloads
 * or installs anything; the admin page only shows a notice with a link. Nothing about the appliance is sent
 * (the User-Agent carries the plugin version, which GitHub requires some User-Agent for).
 */
public final class UpdateCheck {
    public static final String REPO = "TheModin/morpheus-appliance-tls";
    public static final String DEFAULT_URL = "https://api.github.com/repos/" + REPO + "/releases?per_page=15";
    /** Only links into this repository are shown, whatever the response says. */
    static final String LINK_PREFIX = "https://github.com/" + REPO + "/";
    private static final int MAX_BYTES = 1_000_000;

    private UpdateCheck() { }

    /** Dotted numeric version ("v0.11.3" -> [0,11,3]); null when it is not one. */
    static int[] parse(String v) {
        if (v == null) {
            return null;
        }
        String s = v.trim();
        if (s.startsWith("v") || s.startsWith("V")) {
            s = s.substring(1);
        }
        int dash = s.indexOf('-');
        if (dash >= 0) {
            s = s.substring(0, dash);
        }
        String[] parts = s.split("\\.");
        if (parts.length == 0 || parts.length > 4) {
            return null;
        }
        int[] out = new int[parts.length];
        for (int i = 0; i < parts.length; i++) {
            if (!parts[i].matches("\\d{1,6}")) {
                return null;
            }
            out[i] = Integer.parseInt(parts[i]);
        }
        return out;
    }

    /** Negative when a is older than b. Missing trailing parts count as 0. */
    static int compare(int[] a, int[] b) {
        for (int i = 0; i < Math.max(a.length, b.length); i++) {
            int x = i < a.length ? a[i] : 0;
            int y = i < b.length ? b[i] : 0;
            if (x != y) {
                return Integer.compare(x, y);
            }
        }
        return 0;
    }

    /**
     * @param current the running plugin version (may be null/unparsable: then no update is claimed)
     * @return a map for the UI: current, latest, url, prerelease, publishedAt, updateAvailable, or error
     */
    public static Map<String, Object> check(String current, String url, int timeoutMs) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("current", current);
        try {
            HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofMillis(timeoutMs)).build();
            HttpRequest req = HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofMillis(timeoutMs))
                    .header("Accept", "application/vnd.github+json")
                    .header("User-Agent", "morpheus-appliance-tls/" + (current == null ? "unknown" : current))
                    .GET().build();
            HttpResponse<String> r = http.send(req, HttpResponse.BodyHandlers.ofString());
            if (r.statusCode() != 200) {
                out.put("error", "GitHub answered HTTP " + r.statusCode());
                return out;
            }
            if (r.body().length() > MAX_BYTES) {
                out.put("error", "The release list is unexpectedly large");
                return out;
            }
            int[] best = null;
            String bestTag = null;
            String bestUrl = null;
            String bestDate = null;
            boolean bestPre = false;
            // the JSON class only parses objects, so wrap the top-level array
            for (JSON.Value v : JSON.parse("{\"r\":" + r.body() + "}").get("r").asArray()) {
                JSON o = v.asObject();
                if (flag(o, "draft")) {
                    continue;
                }
                String tag = o.get("tag_name").isPresent() ? o.get("tag_name").asString() : null;
                int[] ver = parse(tag);
                if (ver == null || (best != null && compare(ver, best) <= 0)) {
                    continue;
                }
                best = ver;
                bestTag = tag;
                bestPre = flag(o, "prerelease");
                bestDate = o.get("published_at").isPresent() ? o.get("published_at").asString() : null;
                String link = o.get("html_url").isPresent() ? o.get("html_url").asString() : null;
                bestUrl = link != null && link.startsWith(LINK_PREFIX) ? link : LINK_PREFIX + "releases";
            }
            if (best == null) {
                out.put("error", "No releases found");
                return out;
            }
            int[] cur = parse(current);
            out.put("latest", bestTag.replaceFirst("^[vV]", ""));
            out.put("url", bestUrl);
            out.put("prerelease", bestPre);
            out.put("publishedAt", bestDate);
            out.put("updateAvailable", cur != null && compare(cur, best) < 0);
            return out;
        } catch (IOException | RuntimeException e) {
            out.put("error", "Could not check for updates: " + (e.getMessage() != null ? e.getMessage() : e.toString()));
            return out;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            out.put("error", "Interrupted");
            return out;
        }
    }

    private static boolean flag(JSON o, String key) {
        return o.get(key).isPresent() && o.get(key).asBoolean();
    }
}
