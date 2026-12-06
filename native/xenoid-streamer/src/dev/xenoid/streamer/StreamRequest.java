package dev.xenoid.streamer;

import java.io.IOException;
import java.io.InputStream;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.TimeUnit;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

final class StreamRequest {
    private static final int MAX_HEADER_BYTES = 8192;
    private static final long HEADER_TIMEOUT_NS = TimeUnit.SECONDS.toNanos(2);
    private static final int NONCE_HEX_LENGTH = 32;
    private static final int HMAC_HEX_LENGTH = 64;
    private static final byte[] TOKEN_HEADER = "x-xenoid-token".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] NONCE_HEADER = "x-xenoid-nonce".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] CONTENT_LENGTH = "content-length".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] TRANSFER_ENCODING = "transfer-encoding".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] HEX_DIGITS = "0123456789abcdef".getBytes(StandardCharsets.US_ASCII);

    static final class Token {
        static final int MIN_LENGTH = 32;
        static final int MAX_LENGTH = 64;
        private static final int MAX_CANDIDATE_HASH = 128;

        private final int expectedLength;
        private final byte[] digest;
        private volatile boolean cleared;

        private Token(int expectedLength, byte[] digest) {
            this.expectedLength = expectedLength;
            this.digest = digest;
        }

        static Token read(InputStream input) throws IOException {
            return read(input, false);
        }

        static Token readExact(InputStream input) throws IOException {
            return read(input, true);
        }

        private static Token read(InputStream input, boolean requireEof) throws IOException {
            byte[] bytes = new byte[MAX_LENGTH + 1];
            try {
                int count = 0;
                boolean sawNewline = false;
                while (count < bytes.length) {
                    int value = input.read();
                    if (value < 0) break;
                    if (value == '\n') {
                        sawNewline = true;
                        break;
                    }
                    bytes[count++] = (byte) value;
                }
                if (sawNewline && requireEof && input.read() != -1) {
                    throw new IOException("streamer_token_invalid");
                }
                if (!sawNewline && count == bytes.length) {
                    throw new IOException("streamer_token_invalid");
                }
                if (count != MIN_LENGTH && count != MAX_LENGTH) {
                    throw new IOException("streamer_token_invalid");
                }
                if (!isLowerHex(bytes, 0, count)) {
                    throw new IOException("streamer_token_invalid");
                }
                MessageDigest hash = sha256();
                hash.update(bytes, 0, count);
                return new Token(count, hash.digest());
            } finally {
                Arrays.fill(bytes, (byte) 0);
            }
        }

        boolean matchesDirect(byte[] bytes, int offset, int length) {
            if (cleared || bytes == null || offset < 0 || length < 0
                    || offset > bytes.length - length) {
                return false;
            }
            MessageDigest hash = sha256();
            hash.update(bytes, offset, Math.min(length, MAX_CANDIDATE_HASH));
            byte[] candidate = hash.digest();
            try {
                boolean digestEqual = MessageDigest.isEqual(digest, candidate);
                return !cleared && digestEqual && length == expectedLength;
            } finally {
                Arrays.fill(candidate, (byte) 0);
            }
        }

        boolean matchesHmac(byte[] bytes, int offset, int length,
                            String nonce, String method, String target) {
            if (cleared || bytes == null || offset < 0 || length < 0
                    || offset > bytes.length - length
                    || nonce == null || method == null || target == null) {
                return false;
            }
            byte[] expectedHex = hmacHex("request\n" + nonce + "\n" + method + "\n" + target);
            byte[] candidate = new byte[HMAC_HEX_LENGTH];
            try {
                int copyLen = Math.min(length, HMAC_HEX_LENGTH);
                System.arraycopy(bytes, offset, candidate, 0, copyLen);
                boolean equal = MessageDigest.isEqual(expectedHex, candidate);
                return !cleared && equal && length == HMAC_HEX_LENGTH;
            } finally {
                Arrays.fill(expectedHex, (byte) 0);
                Arrays.fill(candidate, (byte) 0);
            }
        }

        byte[] responseProof(String nonce, int status) {
            if (cleared || nonce == null) return null;
            return hmacHex("response\n" + nonce + "\n" + status);
        }

        private byte[] hmacHex(String message) {
            byte[] raw = null;
            try {
                Mac mac = Mac.getInstance("HmacSHA256");
                mac.init(new SecretKeySpec(digest, "HmacSHA256"));
                raw = mac.doFinal(message.getBytes(StandardCharsets.US_ASCII));
                return toHexAscii(raw);
            } catch (GeneralSecurityException impossible) {
                throw new AssertionError(impossible);
            } finally {
                if (raw != null) Arrays.fill(raw, (byte) 0);
            }
        }

        void clear() {
            cleared = true;
            Arrays.fill(digest, (byte) 0);
        }

        private static MessageDigest sha256() {
            try {
                return MessageDigest.getInstance("SHA-256");
            } catch (NoSuchAlgorithmException impossible) {
                throw new AssertionError(impossible);
            }
        }
    }

    static final class Malformed extends IOException { }

    final boolean authenticated;
    final String method;
    final String path;
    private final String query;
    final String authNonce;
    final boolean earlyIdr;
    final boolean invalidControl;
    final boolean trailingBytes;

    private StreamRequest(boolean authenticated, String method, String target,
                          String authNonce, byte[] bytes, int bodyStart, int length) {
        this.authenticated = authenticated;
        this.method = method;
        int separator = target.indexOf('?');
        this.path = separator >= 0 ? target.substring(0, separator) : target;
        this.query = separator >= 0 ? target.substring(separator + 1) : null;
        this.authNonce = authNonce;
        this.trailingBytes = bodyStart < length;
        boolean idr = false;
        boolean invalid = false;
        for (int index = bodyStart; index < length; index++) {
            if (bytes[index] == 'I') idr = true;
            else invalid = true;
        }
        earlyIdr = idr;
        invalidControl = invalid;
    }

    static StreamRequest read(Socket socket, Token token) throws IOException {
        InputStream input = socket.getInputStream();
        byte[] bytes = new byte[MAX_HEADER_BYTES];
        int length = 0;
        long deadline = System.nanoTime() + HEADER_TIMEOUT_NS;
        try {
            while (length < bytes.length) {
                long remaining = deadline - System.nanoTime();
                if (remaining <= 0) throw new SocketTimeoutException();
                socket.setSoTimeout((int) Math.max(1, TimeUnit.NANOSECONDS.toMillis(remaining)));
                int count = input.read(bytes, length, bytes.length - length);
                if (count < 0) {
                    if (length == 0) return null;
                    throw new Malformed();
                }
                int end = length + count;
                for (int index = Math.max(0, length - 3); index + 3 < end; index++) {
                    if (bytes[index] == '\r' && bytes[index + 1] == '\n'
                            && bytes[index + 2] == '\r' && bytes[index + 3] == '\n') {
                        return parse(bytes, index + 4, end, token);
                    }
                }
                length = end;
            }
            throw new Malformed();
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
    }

    private static StreamRequest parse(byte[] bytes, int bodyStart, int length, Token token)
            throws Malformed {
        int end = lineEnd(bytes, 0, bodyStart);
        for (int index = 0; index < end; index++) {
            if (bytes[index] < 0x20 || bytes[index] > 0x7e) throw new Malformed();
        }
        String first = new String(bytes, 0, end, StandardCharsets.US_ASCII);
        String[] parts = first.split(" ", -1);
        if (parts.length != 3 || parts[0].isEmpty() || !parts[1].startsWith("/")
                || !("HTTP/1.1".equals(parts[2]) || "HTTP/1.0".equals(parts[2]))) {
            throw new Malformed();
        }
        int tokenCount = 0;
        int tokenLeft = 0;
        int tokenLen = 0;
        int nonceCount = 0;
        String nonce = null;
        boolean nonceValid = false;
        boolean contentLengthSeen = false;
        for (int start = end + 2; start < bodyStart - 2; start = end + 2) {
            end = lineEnd(bytes, start, bodyStart);
            int colon = start;
            while (colon < end && headerNameByte(bytes[colon])) colon++;
            if (colon == start || colon == end || bytes[colon] != ':') throw new Malformed();
            int left = colon + 1;
            while (left < end && whitespace(bytes[left])) left++;
            int right = end;
            while (right > left && whitespace(bytes[right - 1])) right--;
            for (int index = left; index < right; index++) {
                byte value = bytes[index];
                if ((value < 0x20 && value != '\t') || value > 0x7e) throw new Malformed();
            }
            if (headerEquals(bytes, start, colon, TOKEN_HEADER)) {
                tokenCount++;
                tokenLeft = left;
                tokenLen = right - left;
            } else if (headerEquals(bytes, start, colon, NONCE_HEADER)) {
                nonceCount++;
                int nLen = right - left;
                if (nonceCount == 1 && nLen == NONCE_HEX_LENGTH && isLowerHex(bytes, left, nLen)) {
                    nonce = new String(bytes, left, nLen, StandardCharsets.US_ASCII);
                    nonceValid = true;
                } else {
                    nonceValid = false;
                }
            } else if (headerEquals(bytes, start, colon, CONTENT_LENGTH)) {
                if (contentLengthSeen || right - left != 1 || bytes[left] != '0') {
                    throw new Malformed();
                }
                contentLengthSeen = true;
            } else if (headerEquals(bytes, start, colon, TRANSFER_ENCODING)) {
                throw new Malformed();
            }
        }
        boolean authenticated = false;
        String validatedNonce = null;
        if (tokenCount == 1) {
            if (nonceCount == 1 && nonceValid) {
                authenticated = token.matchesHmac(bytes, tokenLeft, tokenLen,
                        nonce, parts[0], parts[1]);
                if (authenticated) {
                    validatedNonce = nonce;
                }
            } else if (nonceCount == 0) {
                authenticated = token.matchesDirect(bytes, tokenLeft, tokenLen);
            }
        }
        return new StreamRequest(authenticated, parts[0], parts[1], validatedNonce,
                bytes, bodyStart, length);
    }

    private static boolean isLowerHex(byte[] bytes, int offset, int length) {
        for (int index = 0; index < length; index++) {
            byte value = bytes[offset + index];
            if (!((value >= '0' && value <= '9') || (value >= 'a' && value <= 'f'))) {
                return false;
            }
        }
        return true;
    }

    private static byte[] toHexAscii(byte[] raw) {
        byte[] hex = new byte[raw.length * 2];
        for (int index = 0; index < raw.length; index++) {
            int value = raw[index] & 0xff;
            hex[index * 2] = HEX_DIGITS[value >>> 4];
            hex[index * 2 + 1] = HEX_DIGITS[value & 0x0f];
        }
        return hex;
    }

    private static int lineEnd(byte[] bytes, int start, int limit) throws Malformed {
        for (int index = start; index + 1 < limit; index++) {
            if (bytes[index] == '\r' && bytes[index + 1] == '\n') return index;
        }
        throw new Malformed();
    }

    private static boolean whitespace(byte value) {
        return value == ' ' || value == '\t';
    }

    private static boolean headerNameByte(byte value) {
        return value >= 'a' && value <= 'z' || value >= 'A' && value <= 'Z'
                || value >= '0' && value <= '9' || "!#$%&'*+-.^_`|~".indexOf(value) >= 0;
    }

    private static boolean headerEquals(byte[] bytes, int start, int end, byte[] name) {
        if (end - start != name.length) return false;
        for (int index = 0; index < name.length; index++) {
            int value = bytes[start + index];
            if (value >= 'A' && value <= 'Z') value += 'a' - 'A';
            if (value != name[index]) return false;
        }
        return true;
    }

    boolean hasQuery() {
        return query != null;
    }

    private Map<String, String> parameters() throws Malformed {
        Map<String, String> parameters = new HashMap<>();
        if (query == null) return parameters;
        for (String field : query.split("&", -1)) {
            int separator = field.indexOf('=');
            if (separator <= 0 || separator == field.length() - 1) throw new Malformed();
            if (parameters.put(field.substring(0, separator), field.substring(separator + 1))
                    != null) throw new Malformed();
        }
        return parameters;
    }

    private static int integer(Map<String, String> values, String name, int fallback,
                               int min, int max) throws Malformed {
        String value = values.remove(name);
        if (value == null) return fallback;
        if (value.isEmpty() || value.length() > Integer.toString(max).length()) {
            throw new Malformed();
        }
        if (value.length() > 1 && value.charAt(0) == '0') throw new Malformed();
        int number = 0;
        for (int index = 0; index < value.length(); index++) {
            char digit = value.charAt(index);
            if (digit < '0' || digit > '9') throw new Malformed();
            number = number * 10 + digit - '0';
        }
        if (number < min || number > max) throw new Malformed();
        return number;
    }

    static final class Screenshot {
        final int maxSize;
        final boolean jpeg;
        final int quality;

        Screenshot(int maxSize, boolean jpeg, int quality) {
            this.maxSize = maxSize;
            this.jpeg = jpeg;
            this.quality = quality;
        }
    }

    Screenshot screenshot() throws Malformed {
        Map<String, String> values = parameters();
        int maxSize = integer(values, "maxSize", 1080, 64, 4096);
        int quality = integer(values, "quality", 85, 1, 100);
        String format = values.remove("format");
        boolean jpeg = "jpeg".equals(format);
        if (!values.isEmpty() || (format != null && !jpeg && !"png".equals(format))) {
            throw new Malformed();
        }
        return new Screenshot(maxSize, jpeg, quality);
    }

    static final class Video {
        final int maxSize;
        final int fps;
        final int bitrate;
        final boolean audio;

        Video(int maxSize, int fps, int bitrate, boolean audio) {
            this.maxSize = maxSize;
            this.fps = fps;
            this.bitrate = bitrate;
            this.audio = audio;
        }

        @Override public boolean equals(Object other) {
            if (!(other instanceof Video)) return false;
            Video video = (Video) other;
            return maxSize == video.maxSize && fps == video.fps && bitrate == video.bitrate
                    && audio == video.audio;
        }

        @Override public int hashCode() {
            return Objects.hash(maxSize, fps, bitrate, audio);
        }
    }

    Video video() throws Malformed {
        Map<String, String> values = parameters();
        int maxSize = integer(values, "maxSize", 1080, 240, 2160);
        int fps = integer(values, "fps", 60, 1, 60);
        int bitrate = integer(values, "bitrate", 4000000, 250000, 20000000);
        boolean audio = integer(values, "audio", 1, 0, 1) == 1;
        if (!values.isEmpty()) throw new Malformed();
        return new Video(maxSize, fps, bitrate, audio);
    }
}
