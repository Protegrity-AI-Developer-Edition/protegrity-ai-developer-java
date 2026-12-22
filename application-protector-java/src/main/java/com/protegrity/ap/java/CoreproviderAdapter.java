package com.protegrity.ap.java;

import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.Base64;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;

import org.apache.http.client.methods.CloseableHttpResponse;
import org.apache.http.client.methods.HttpPost;
import org.apache.http.client.config.RequestConfig;
import org.apache.http.client.HttpRequestRetryHandler;
import org.apache.http.entity.StringEntity;
import org.apache.http.impl.client.CloseableHttpClient;
import org.apache.http.impl.client.DefaultHttpRequestRetryHandler;
import org.apache.http.util.EntityUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.protegrity.ap.java.auth.AuthProvider;
import com.protegrity.ap.java.config.SDKConfig;
import com.protegrity.ap.java.config.SystemTrust;

/**
 * Adapter for communication with Protegrity Core Provider services.
 * 
 * <p>This class handles low-level HTTP communication with the Protegrity API
 * for data protection operations. It manages data type conversions, encoding/decoding,
 * and request/response handling.
 * 
 * @since 1.0.1
 */
public class CoreproviderAdapter {
    private static final Logger logger = LoggerFactory.getLogger(CoreproviderAdapter.class);

    interface Sleeper {
        void sleep(long millis) throws InterruptedException;
    }

    static Sleeper sleeper = Thread::sleep;

    private SessionHandler sessionHandler = null;

    /**
     * Constructs a new CoreproviderAdapter with the specified session handler.
     * 
     * @param sessionHandler the session handler for managing user sessions
     * @throws ProtectorException if initialization fails
     */
    public CoreproviderAdapter(SessionHandler sessionHandler) throws ProtectorException {
    this.sessionHandler = sessionHandler;
    }

    /**
     * Converts various array types to String array.
     * 
     * <p>Supports conversion from primitive arrays (short[], int[], long[], float[], double[]),
     * char[][], byte[][], and Date[] to String[].
     * 
     * @param input the input array to convert
     * @return String array representation of the input
     * @throws IllegalArgumentException if the input type is not supported
     */
    public String[] convertToStringArray(Object input) {
        if (input == null) return new String[0];

        if (input instanceof short[]) {
            short[] arr = (short[]) input;
            String[] result = new String[arr.length];
            for (int i = 0; i < arr.length; i++) {
            result[i] = Short.toString(arr[i]);
            }
            return result;
        } else if (input instanceof int[]) {
            int[] arr = (int[]) input;
            String[] result = new String[arr.length];
            for (int i = 0; i < arr.length; i++) {
                result[i] = Integer.toString(arr[i]);
            }
            return result;
        } else if (input instanceof long[]) {
            long[] arr = (long[]) input;
            String[] result = new String[arr.length];
            for (int i = 0; i < arr.length; i++) {
                result[i] = Long.toString(arr[i]);
            }
            return result;
        } else if (input instanceof float[]) {
            float[] arr = (float[]) input;
            String[] result = new String[arr.length];
            for (int i = 0; i < arr.length; i++) {
                result[i] = Float.toString(arr[i]);
            }
            return result;
        } else if (input instanceof double[]) {
            double[] arr = (double[]) input;
            String[] result = new String[arr.length];
            for (int i = 0; i < arr.length; i++) {
                result[i] = Double.toString(arr[i]);
            }
            return result;
        } else if (input instanceof char[][]) {
            char[][] arr = (char[][]) input;
            String[] result = new String[arr.length];
            for (int i = 0; i < arr.length; i++) {
                result[i] = new String(arr[i]);
            }
            return result;
        } else if (input instanceof byte[][]) {
            byte[][] arr = (byte[][]) input;
            String[] result = new String[arr.length];
            for (int i = 0; i < arr.length; i++) {
                result[i] = Base64.getEncoder().encodeToString(arr[i]);
            }
            return result;
        } else if (input instanceof Date[]) {
            Date[] arr = (Date[]) input;
            String[] result = new String[arr.length];
            SimpleDateFormat dateTimeFormat = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS");
            for (int i = 0; i < arr.length; i++) {
                if (arr[i] != null) {
                    result[i] = dateTimeFormat.format(arr[i]);
                } else {
                    result[i] = null;
                }
            }
            return result;
    
        } else {
            throw new IllegalArgumentException("Unsupported input type: " + input.getClass());
        }
    }

    /**
     * Decodes Base64-encoded strings to UTF-8 strings.
     * 
     * @param base64Input array of Base64-encoded strings
     * @return array of decoded UTF-8 strings
     */
    public String[] decodeBase64ToUtf8Strings(String[] base64Input) {
        String[] result = new String[base64Input.length];
        for (int i = 0; i < base64Input.length; i++) {
            byte[] decoded = Base64.getDecoder().decode(base64Input[i]);
            result[i] = new String(decoded, StandardCharsets.UTF_8);
        }
        return result;
    }

    public String sendApiRequest(String operationType, String jwtToken, String apiKey, String jsonPayload) throws ProtectorException {
        try (CloseableHttpClient httpClient = SystemTrust.clientBuilder().build()) {
            // Construct URL
            String runtimeHost = System.getenv().getOrDefault("DEV_EDITION_HOST", "api.developer-edition.protegrity.com");
            String runtimeVersion = System.getenv().getOrDefault("DEV_EDITION_VERSION", "1");
            String urlStr = String.format("https://%s/v%s/%s", runtimeHost, runtimeVersion, operationType);
            
            // Create POST request
            HttpPost httpPost = new HttpPost(urlStr);
            httpPost.setHeader("Content-Type", "application/json");
            httpPost.setHeader("x-api-key", apiKey);
            httpPost.setHeader("Authorization", "Bearer " + jwtToken);
            httpPost.setEntity(new StringEntity(jsonPayload, StandardCharsets.UTF_8));

            // Execute request
            try (CloseableHttpResponse response = httpClient.execute(httpPost)) {
                int statusCode = response.getStatusLine().getStatusCode();
                String responseBody = EntityUtils.toString(response.getEntity(), StandardCharsets.UTF_8);
                return responseBody;
            }
        } catch (Exception e) {
            logger.error("Error during API request: {}", e.getMessage(), e);
            throw new ProtectorException("Error during API request: " + e.getMessage());
        }
    }

    /**
     * Send an API request using the new auth provider pattern.
     *
     * @param operationType the operation (protect, unprotect, reprotect)
     * @param jsonPayload   JSON request body
     * @param authProvider  the authentication provider
     * @param config        SDK configuration
     * @return response body string
     * @throws ProtectorException if the request fails
     */
    public String sendRequest(String operationType, String jsonPayload,
                              AuthProvider authProvider, SDKConfig config) throws ProtectorException {
        int timeoutSec = resolveTimeoutSeconds(config);
        int maxRetries = resolveMaxRetries(config);

        RequestConfig requestConfig = buildRequestConfig(timeoutSec * 1000);
        HttpRequestRetryHandler retryHandler = buildRetryHandler(maxRetries);

        CloseableHttpClient httpClient = SystemTrust.clientBuilder()
                .setDefaultRequestConfig(requestConfig)
                .setRetryHandler(retryHandler)
                .build();

        try (CloseableHttpClient client = httpClient) {
            String urlStr = config.getBaseUrl(operationType);
            byte[] bodyBytes = jsonPayload.getBytes(StandardCharsets.UTF_8);

            while (true) {
                // Build headers and apply auth
                Map<String, String> headers = new HashMap<>();
                headers.put("Content-Type", "application/json");
                headers = authProvider.authenticateRequest("POST", urlStr, headers, bodyBytes);

                // Create POST request
                HttpPost httpPost = new HttpPost(urlStr);
                for (Map.Entry<String, String> entry : headers.entrySet()) {
                    httpPost.setHeader(entry.getKey(), entry.getValue());
                }
                httpPost.setEntity(new StringEntity(jsonPayload, StandardCharsets.UTF_8));

                // Execute request
                int statusCode;
                String responseBody;
                try (CloseableHttpResponse response = client.execute(httpPost)) {
                    statusCode = response.getStatusLine().getStatusCode();
                    responseBody = EntityUtils.toString(response.getEntity(), StandardCharsets.UTF_8);
                }
                long delayMillis = authProvider.retryDelayMillis(statusCode, responseBody);
                if (delayMillis <= 0) {
                    return responseBody;
                }
                if (!pause(delayMillis)) {
                    return responseBody;
                }
            }
        } catch (Exception e) {
            logger.error("Error during API request: {}", e.getMessage(), e);
            throw new ProtectorException("Error during API request: " + e.getMessage());
        }
    }

    /** Waits before a resend; false if the thread was interrupted (the interrupt flag is kept). */
    private boolean pause(long delayMillis) {
        try {
            sleeper.sleep(delayMillis);
            return true;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        }
    }

    public String buildProtectPayload(String user, String dataElementName, String[] input, byte[] externalIv, String encodingType) throws ProtectorException {
        StringBuilder jsonBuilder = new StringBuilder();
        if(user == null)
        {
           throw new ProtectorException("User name can not be null or empty.");
        }
        if(dataElementName == null)
        {
            throw new ProtectorException("DataElement name can not be null or empty.");
        }
        jsonBuilder.append("{")
            .append("\"encoding\": \"").append(encodingType).append("\",")
            .append("\"query_id\": \"1\",")
            .append("\"user\": \"").append(user).append("\",")
            .append("\"data_element\": \"").append(dataElementName).append("\",");
        if (externalIv != null && externalIv.length > 0) {
            String ivEncoded = Base64.getEncoder().encodeToString(externalIv); // Encode bytes to Base64
            jsonBuilder.append("\"external_iv\": \"").append(ivEncoded).append("\",");
        }
        jsonBuilder.append("\"data\": [");
        for (int i = 0; i < input.length; i++) {
        jsonBuilder.append("\"").append(input[i]).append("\"");
        if (i < input.length - 1) jsonBuilder.append(",");
        }
        jsonBuilder.append("]}");
        return jsonBuilder.toString();
    }

    public String buildReprotectPayload(String user, String newDataElementName,String oldDataElementName, String[] input, byte[] newExternalIv, byte[] oldExternalIv, String encodingType) throws ProtectorException{
        if(user == null) 
        {
            throw new ProtectorException("User name can not be null or empty.");
        }
        if(oldDataElementName == null)
        {
            throw new ProtectorException( "Old DataElement name can not be null or empty.");
        }
        if(newDataElementName == null)
        {
            throw new ProtectorException("New DataElement name can not be null or empty.");
        }   
        StringBuilder jsonBuilder = new StringBuilder();
        jsonBuilder.append("{")
        .append("\"encoding\": \"").append(encodingType).append("\",")
        .append("\"query_id\": \"1\",")
        .append("\"user\": \"").append(user).append("\",")
        .append("\"old_data_element\": \"").append(oldDataElementName).append("\",")
        .append("\"data_element\": \"").append(newDataElementName).append("\",");
        if (oldExternalIv != null && oldExternalIv.length > 0) {
        String ivEncoded = Base64.getEncoder().encodeToString(oldExternalIv); // Encode bytes to Base64
        jsonBuilder.append("\"old_external_iv\": \"").append(ivEncoded).append("\",");
        }
        if (newExternalIv != null && newExternalIv.length > 0) {
        String ivEncoded = Base64.getEncoder().encodeToString(newExternalIv); // Encode bytes to Base64
        jsonBuilder.append("\"new_external_iv\": \"").append(ivEncoded).append("\",");
        }
        jsonBuilder.append("\"data\": [");
        for (int i = 0; i < input.length; i++) {
        jsonBuilder.append("\"").append(input[i]).append("\"");
        if (i < input.length - 1) jsonBuilder.append(",");
        }
        jsonBuilder.append("]}");
        return jsonBuilder.toString();
    }


    public ParseResult parseResultsToOutput( SessionObject sessionObj, String jsonResponse, Class<?> targetType, String encodingType) throws ProtectorException {
        try {
            ObjectMapper mapper = new ObjectMapper();
            JsonNode rootNode = mapper.readTree(jsonResponse);

            // Extract results as String[]
            String[] stringResults = new String[0];
            if (rootNode.has("results")) {
                JsonNode resultsNode = rootNode.get("results");
                stringResults = new String[resultsNode.size()];
                for (int i = 0; i < resultsNode.size(); i++) {
                    stringResults[i] = resultsNode.get(i).asText();
                }
            }

            if (rootNode.has("encoding")) {
                String respEncoding = rootNode.get("encoding").asText();
                if (!respEncoding.equals(encodingType)) {
                    throw new ProtectorException("Unsupported algorithm or unsupported action for the specific data element.");
                }
            }

            Object convertedArray;
            boolean success = rootNode.has("success") && rootNode.get("success").asBoolean();
           
            if (!success) {
            String errorMessage = rootNode.has("error_msg") ? rootNode.get("error_msg").asText()
                    : rootNode.has("message") ? rootNode.get("message").asText()
                    : "Unknown error";

            // Get mapped error details
            ErrorMapper.ErrorDetail detail = ErrorMapper.getErrorDetail(errorMessage);
            int errorCode = detail.getErrorCode();
            String finalErrorMessage = detail.getErrorMessage();

            // Save to session
            saveResultInSession(sessionObj, null, finalErrorMessage, errorCode);

            // Throw exception immediately
            throw new ProtectorException(finalErrorMessage);
            }

            if (targetType == null || targetType.equals(String[].class)) {
                String[] stringResult;
                if (encodingType.equals("base64")) {
                    stringResult = decodeBase64ToUtf8Strings(stringResults);
                    convertedArray = stringResult;
                }
                else{
                    convertedArray = stringResults;
                }
            } else if (targetType.equals(short[].class)) {
                String[] stringResult;
                if (encodingType.equals("base64")) {
                    stringResult = decodeBase64ToUtf8Strings(stringResults);
                } else {
                    stringResult = stringResults;
                }
                short[] arr = new short[stringResult.length];
                for (int i = 0; i < stringResult.length; i++) {
                    arr[i] = Short.parseShort(stringResult[i]);
                }
                convertedArray = arr;
            } else if (targetType.equals(int[].class)) {
                String[] stringResult;
                if (encodingType.equals("base64")) {
                    stringResult = decodeBase64ToUtf8Strings(stringResults);
                } else {
                    stringResult = stringResults;
                }
                int[] arr = new int[stringResult.length];
                for (int i = 0; i < stringResult.length; i++) {
                    arr[i] = Integer.parseInt(stringResult[i]);
                }
                convertedArray = arr;
            } else if (targetType.equals(long[].class)) {
                String[] stringResult;
                if (encodingType.equals("base64")) {
                    stringResult = decodeBase64ToUtf8Strings(stringResults);
                } else {
                    stringResult = stringResults;
                }
                long[] arr = new long[stringResult.length];
                for (int i = 0; i < stringResult.length; i++) {
                arr[i] = Long.parseLong(stringResult[i]);
                }
                convertedArray = arr;
            } else if (targetType.equals(float[].class)) {
                String[] stringResult;
                if (encodingType.equals("base64")) {
                    stringResult = decodeBase64ToUtf8Strings(stringResults);
                } else {
                    stringResult = stringResults;
                }
                float[] arr = new float[stringResult.length];
                for (int i = 0; i < stringResult.length; i++) {
                    arr[i] = Float.parseFloat(stringResult[i]);
                }
                convertedArray = arr;
            } else if (targetType.equals(double[].class)) {
                String[] stringResult;
                if (encodingType.equals("base64")) {
                    stringResult = decodeBase64ToUtf8Strings(stringResults);
                } else {
                    stringResult = stringResults;
                }
                double[] arr = new double[stringResult.length];
                for (int i = 0; i < stringResult.length; i++) {
                    arr[i] = Double.parseDouble(stringResult[i]);
                }
                convertedArray = arr;
            } else if (targetType.equals(char[][].class)) {
                String[] stringResult;
                if (encodingType.equals("base64")) {
                    stringResult = decodeBase64ToUtf8Strings(stringResults);
                } else {
                    stringResult = stringResults;
                }
                char[][] arr = new char[stringResult.length][];
                for (int i = 0; i < stringResult.length; i++) {
                    arr[i] = stringResult[i].toCharArray();
                }
                convertedArray = arr;
            }else if (targetType.equals(byte[][].class)) {
                byte[][] arr = new byte[stringResults.length][];
                for (int i = 0; i < stringResults.length; i++){
                    String s = stringResults[i];
                    if(encodingType.equals("base64")){
                        arr[i] = Base64.getDecoder().decode(s);
                    }
                    else{
                        arr[i] = s.getBytes();
                    }
                }
                convertedArray = arr;
            }else if (targetType.equals(java.util.Date[].class)) {
                Date[] arr = new Date[stringResults.length];
                SimpleDateFormat dateTimeFormat = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS");
                for (int i = 0; i < stringResults.length; i++) {
                    String[] parts = stringResults[i].split("\\|");
                    String dateTimeStr = parts.length > 1 ? parts[1].trim() : parts[0].trim(); // fallback to dateOnly if needed
                    arr[i] = dateTimeFormat.parse(dateTimeStr); // may throw ParseException
                }
                convertedArray = arr;
            } 
            else {
                throw new IllegalArgumentException("Unsupported target type: " + targetType);
            }
            return new ParseResult(success, convertedArray);

        } catch (Exception e) {
            ErrorMapper.ErrorDetail detail = ErrorMapper.getErrorDetail(e.getMessage());
            throw new ProtectorException(detail.getErrorMessage());
        }
    }
  

    public String getVersion() {
        return "1.0.2";
    }

    public String getCoreVersion() {
        return "1.0.2";
    }
  
    public void flush() throws ProtectorException {
        return;
    }
 

    private void saveResultInSession(SessionObject session, int[] errorList, String errorMessage, int errorCode) throws ProtectorException {
        StringBuilder errorMsg = new StringBuilder();
        errorMsg.append(errorMessage);
        sessionHandler.setLastError(session, errorMsg.toString());
    }

    public byte[][] convertToByteArray(Object input, String encoding) {
        if (input == null) return new byte[0][];

        if (input instanceof String[]) {
            String[] arr = (String[]) input;
            byte[][] result = new byte[arr.length][];
            for (int i = 0; i < arr.length; i++) {
                if (arr[i] != null) {
                    result[i] = arr[i].getBytes(java.nio.charset.Charset.forName(encoding));
                }
            }
            return result;
        } else if (input instanceof int[]) {
            int[] arr = (int[]) input;
            byte[][] result = new byte[arr.length][];
            for (int i = 0; i < arr.length; i++) {
                result[i] = Integer.toString(arr[i]).getBytes(java.nio.charset.Charset.forName(encoding));
            }
            return result;
        } else if (input instanceof long[]) {
            long[] arr = (long[]) input;
            byte[][] result = new byte[arr.length][];
            for (int i = 0; i < arr.length; i++) {
                result[i] = Long.toString(arr[i]).getBytes(java.nio.charset.Charset.forName(encoding));
            }
            return result;
        } else if (input instanceof float[]) {
            float[] arr = (float[]) input;
            byte[][] result = new byte[arr.length][];
            for (int i = 0; i < arr.length; i++) {
                result[i] = Float.toString(arr[i]).getBytes(java.nio.charset.Charset.forName(encoding));
            }
            return result;
        } else if (input instanceof double[]) {
            double[] arr = (double[]) input;
            byte[][] result = new byte[arr.length][];
            for (int i = 0; i < arr.length; i++) {
                result[i] = Double.toString(arr[i]).getBytes(java.nio.charset.Charset.forName(encoding));
            }
            return result;
        } else if (input instanceof short[]) {
            short[] arr = (short[]) input;
            byte[][] result = new byte[arr.length][];
            for (int i = 0; i < arr.length; i++) {
                result[i] = Short.toString(arr[i]).getBytes(java.nio.charset.Charset.forName(encoding));
            }
            return result;
        } else if (input instanceof char[][]) {
            char[][] arr = (char[][]) input;
            byte[][] result = new byte[arr.length][];
            for (int i = 0; i < arr.length; i++) {
                if (arr[i] != null) {
                    result[i] = new String(arr[i]).getBytes(java.nio.charset.Charset.forName(encoding));
                }
            }
            return result;
        } else {
            throw new IllegalArgumentException("Unsupported input type: " + input.getClass());
        }
    }

    // ── Resilience helpers (package-private for unit tests) ────────────────
    // request_timeout is in seconds; clamp to at least 1s so a misconfig of
    // "0" doesn't make every call fail instantly.
    static int resolveTimeoutSeconds(SDKConfig config) {
        return Math.max(1, config.getInt("request_timeout", 30));
    }

    // max_retries=0 disables retries entirely; negatives are clamped to 0.
    static int resolveMaxRetries(SDKConfig config) {
        return Math.max(0, config.getInt("max_retries", 3));
    }

    static RequestConfig buildRequestConfig(int timeoutMs) {
        return RequestConfig.custom()
                .setConnectTimeout(timeoutMs)
                .setSocketTimeout(timeoutMs)
                .setConnectionRequestTimeout(timeoutMs)
                .build();
    }

    // Apache HttpClient's retry handler covers IOException-class failures
    // (connection reset, timeout, etc.). It does NOT retry on HTTP status
    // codes — for 429/5xx the caller will see the response and decide.
    // requestSentRetryEnabled=false: don't retry once the request body has
    // started being sent, to avoid accidental double-protect on flaky links.
    static HttpRequestRetryHandler buildRetryHandler(int maxRetries) {
        return new DefaultHttpRequestRetryHandler(maxRetries, false);
    }

}