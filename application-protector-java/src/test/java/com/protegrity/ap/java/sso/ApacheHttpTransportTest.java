package com.protegrity.ap.java.sso;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import com.sun.net.httpserver.HttpServer;

public class ApacheHttpTransportTest {

    private HttpServer server;
    private final AtomicReference<String> received = new AtomicReference<>();

    @Before
    public void setUp() throws IOException {
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/oauth2/token", exchange -> {
            received.set(exchange.getRequestMethod() + " "
                + exchange.getRequestHeaders().getFirst("Content-Type") + " "
                + new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            byte[] body = "{\"id_token\":\"t\"}".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(body);
            }
        });
        server.createContext("/redirect", exchange -> {
            exchange.getResponseHeaders().add("Location", "/oauth2/token");
            exchange.sendResponseHeaders(302, -1);
            exchange.close();
        });
        server.start();
    }

    @After
    public void tearDown() {
        server.stop(0);
    }

    private String url(String path) {
        return "http://127.0.0.1:" + server.getAddress().getPort() + path;
    }

    @Test
    public void postsBodyAndReturnsResponse() throws IOException {
        HttpTransport.Response r = new ApacheHttpTransport().post(url("/oauth2/token"),
            Map.of("Content-Type", "application/x-www-form-urlencoded"), "a=1&b=2", 5);
        assertEquals(200, r.status());
        assertEquals("{\"id_token\":\"t\"}", r.body());
        assertEquals("POST application/x-www-form-urlencoded a=1&b=2", received.get());
    }

    @Test
    public void doesNotFollowRedirects() throws IOException {
        HttpTransport.Response r = new ApacheHttpTransport().post(url("/redirect"), Map.of(), "", 5);
        assertEquals(302, r.status());
        assertEquals(null, received.get());
    }

    @Test
    public void unknownHostIsDescribed() {
        try {
            new ApacheHttpTransport().post("https://no-such-host.invalid/oauth2/token", Map.of(), "", 5);
            fail();
        } catch (IOException e) {
            assertTrue(e.getMessage(), e.getMessage().startsWith("could not resolve host"));
        }
    }
}
