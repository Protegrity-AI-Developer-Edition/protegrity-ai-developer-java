package com.protegrity.ap.java.sso;

import java.io.IOException;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.util.Map;

import org.apache.http.client.config.RequestConfig;
import org.apache.http.client.methods.CloseableHttpResponse;
import org.apache.http.client.methods.HttpPost;
import org.apache.http.conn.ConnectTimeoutException;
import org.apache.http.entity.StringEntity;
import org.apache.http.impl.client.CloseableHttpClient;
import org.apache.http.util.EntityUtils;

import com.protegrity.ap.java.config.SystemTrust;

/**
 * {@link HttpTransport} backed by Apache HttpClient, configured like the SDK's API client.
 *
 * @since 1.2.0
 */
public final class ApacheHttpTransport implements HttpTransport {

    @Override
    public Response post(String url, Map<String, String> headers, String body, int timeoutSeconds)
            throws IOException {
        int timeoutMs = Math.max(1, timeoutSeconds) * 1000;
        RequestConfig config = RequestConfig.custom()
            .setConnectTimeout(timeoutMs)
            .setConnectionRequestTimeout(timeoutMs)
            .setSocketTimeout(timeoutMs)
            .setRedirectsEnabled(false)
            .build();
        HttpPost request;
        try {
            request = new HttpPost(url);
        } catch (IllegalArgumentException e) {
            throw new IOException("Invalid URL " + url);
        }
        headers.forEach(request::setHeader);
        request.setEntity(new StringEntity(body, StandardCharsets.UTF_8));
        try (CloseableHttpClient client = SystemTrust.clientBuilder()
                .setDefaultRequestConfig(config)
                .disableRedirectHandling()
                .disableAutomaticRetries()
                .build();
             CloseableHttpResponse response = client.execute(request)) {
            String text = response.getEntity() == null
                ? "" : EntityUtils.toString(response.getEntity(), StandardCharsets.UTF_8);
            return new Response(response.getStatusLine().getStatusCode(), text);
        } catch (UnknownHostException e) {
            throw new IOException("could not resolve host " + e.getMessage(), e);
        } catch (ConnectTimeoutException | SocketTimeoutException e) {
            throw new IOException("timed out", e);
        }
    }
}
