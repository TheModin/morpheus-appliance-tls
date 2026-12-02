package io.github.themodin.morpheus.tls.core

import com.sun.net.httpserver.HttpServer
import spock.lang.Specification
import spock.lang.Unroll

class UpdateCheckSpec extends Specification {

    HttpServer server
    int status = 200
    String body = '[]'
    String seenUserAgent

    def setup() {
        server = HttpServer.create(new InetSocketAddress('127.0.0.1', 0), 0)
        server.createContext('/releases', { ex ->
            seenUserAgent = ex.requestHeaders.getFirst('User-Agent')
            byte[] b = body.bytes
            ex.sendResponseHeaders(status, b.length)
            ex.responseBody.write(b)
            ex.close()
        })
        server.start()
    }

    def cleanup() { server.stop(0) }

    String url() { "http://127.0.0.1:${server.address.port}/releases" }

    static String rel(String tag, boolean pre = false, boolean draft = false, String link = null) {
        """{"tag_name":"$tag","prerelease":$pre,"draft":$draft,"published_at":"2026-12-02T10:00:00Z",""" +
        """"html_url":"${link ?: 'https://github.com/TheModin/morpheus-appliance-tls/releases/tag/' + tag}"}"""
    }

    @Unroll
    def "version compare #a vs #b"() {
        expect:
        Integer.signum(UpdateCheck.compare(UpdateCheck.parse(a), UpdateCheck.parse(b))) == expected
        where:
        a         | b         | expected
        'v0.11.3' | '0.11.4'  | -1
        '0.11.3'  | 'v0.11.3' | 0
        '0.11.10' | '0.11.9'  | 1
        '1.0'     | '0.99.9'  | 1
        '0.11'    | '0.11.0'  | 0
    }

    def "unparsable versions are rejected"() {
        expect:
        UpdateCheck.parse(v) == null
        where:
        v << [null, '', 'abc', '1.x', '1.2.3.4.5', 'v']
    }

    def "a newer release is reported with its link; User-Agent carries the version"() {
        given:
        body = "[${rel('v0.11.4', true)},${rel('v0.11.3')},${rel('v0.10.6')}]"
        when:
        def r = UpdateCheck.check('0.11.3', url(), 3000)
        then:
        r.updateAvailable == true
        r.latest == '0.11.4'
        r.prerelease == true
        r.url == 'https://github.com/TheModin/morpheus-appliance-tls/releases/tag/v0.11.4'
        seenUserAgent == 'morpheus-appliance-tls/0.11.3'
    }

    def "up to date when the newest release is the running version"() {
        given:
        body = "[${rel('v0.11.3')},${rel('v0.10.6')}]"
        expect:
        UpdateCheck.check('0.11.3', url(), 3000).updateAvailable == false
    }

    def "drafts and non-version tags are ignored"() {
        given:
        body = "[${rel('v9.9.9', false, true)},${rel('nightly')},${rel('v0.11.3')}]"
        when:
        def r = UpdateCheck.check('0.11.2', url(), 3000)
        then:
        r.latest == '0.11.3'
        r.updateAvailable == true
    }

    def "a link outside the repository is replaced by the repository's releases page"() {
        given:
        body = "[${rel('v0.12.0', false, false, 'https://evil.example/download')}]"
        expect:
        UpdateCheck.check('0.11.3', url(), 3000).url == 'https://github.com/TheModin/morpheus-appliance-tls/releases'
    }

    def "an unknown running version never claims an update"() {
        given:
        body = "[${rel('v0.12.0')}]"
        expect:
        UpdateCheck.check(null, url(), 3000).updateAvailable == false
    }

    def "HTTP errors, bad JSON and unreachable servers give an error, not an exception"() {
        when:
        status = 403
        def a = UpdateCheck.check('0.11.3', url(), 3000)
        status = 200; body = 'not json'
        def b = UpdateCheck.check('0.11.3', url(), 3000)
        def c = UpdateCheck.check('0.11.3', 'http://127.0.0.1:1/releases', 1000)
        then:
        a.error.contains('403')
        b.error
        c.error
        !a.containsKey('updateAvailable')
    }
}
