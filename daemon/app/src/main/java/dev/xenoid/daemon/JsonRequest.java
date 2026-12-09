package dev.xenoid.daemon;

import org.json.JSONObject;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Typed request reader backed by the daemon's bounded, strict JSON grammar. */
final class JsonRequest {
    static final class InvalidRequest extends IllegalArgumentException { }

    private final JSONObject object;

    JsonRequest(String body) {
        object = new JSONObject(parseObject(body, true));
    }

    static Map<String, Object> parseObject(String body, boolean allowDecimals) {
        if (body == null || body.isEmpty()) throw new InvalidRequest();
        return new Parser(body, allowDecimals).parseObject();
    }

    static void requireMethod(String actual, String expected) {
        if (!expected.equals(actual)) throw new InvalidRequest();
    }

    static void requireEmptyBody(String body) {
        if (body != null && !body.isEmpty()) throw new InvalidRequest();
    }

    JsonRequest requireKeys(String... names) {
        if (object.length() != names.length) throw new InvalidRequest();
        for (String name : names) {
            if (!object.has(name)) throw new InvalidRequest();
        }
        return this;
    }
    JsonRequest requireKeysWithOptional(String[] required, String... optional) {
        int expected = required.length;
        for (String name : required) {
            if (!object.has(name)) throw new InvalidRequest();
        }
        for (String name : optional) {
            if (object.has(name)) expected++;
        }
        if (object.length() != expected) throw new InvalidRequest();
        return this;
    }

    int requireInt(String name) {
        Object value = object.opt(name);
        if (!(value instanceof Long) && !(value instanceof Integer)) throw new InvalidRequest();
        long number = ((Number) value).longValue();
        if (number < Integer.MIN_VALUE || number > Integer.MAX_VALUE) throw new InvalidRequest();
        return (int) number;
    }

    boolean requireBoolean(String name) {
        Object value = object.opt(name);
        if (!(value instanceof Boolean)) throw new InvalidRequest();
        return (Boolean) value;
    }
    boolean optionalBoolean(String name, boolean defaultValue) {
        if (!object.has(name)) return defaultValue;
        return requireBoolean(name);
    }

    String requireNonEmptyString(String name) {
        Object value = object.opt(name);
        if (!(value instanceof String)) throw new InvalidRequest();
        String text = (String) value;
        if (text.trim().isEmpty() || text.indexOf('\0') >= 0) throw new InvalidRequest();
        return text;
    }

    String requireScalarString(String name) {
        Object value = object.opt(name);
        if (!(value instanceof String) && !(value instanceof Number)
                && !(value instanceof Boolean)) throw new InvalidRequest();
        String text = String.valueOf(value);
        if (text.indexOf('\0') >= 0) throw new InvalidRequest();
        return text;
    }

    double requireDouble(String name) {
        Object value = object.opt(name);
        if (!(value instanceof Number)) throw new InvalidRequest();
        double number = ((Number) value).doubleValue();
        if (!Double.isFinite(number)) throw new InvalidRequest();
        return number;
    }

    JSONObject requireObject(String name) {
        Object value = object.opt(name);
        if (!(value instanceof JSONObject)) throw new InvalidRequest();
        return (JSONObject) value;
    }

    /** Shared with proxy admission; proxy requests deliberately reject decimals. */
    private static final class Parser {
        private static final int MAX_DEPTH = 8;
        private static final int MAX_VALUES = 2048;
        private final String text;
        private final boolean allowDecimals;
        private int offset;
        private int values;

        Parser(String text, boolean allowDecimals) {
            this.text = text;
            this.allowDecimals = allowDecimals;
        }

        Map<String, Object> parseObject() {
            skipWhitespace();
            Object value = parseValue(0);
            skipWhitespace();
            if (!(value instanceof Map) || offset != text.length()) throw new InvalidRequest();
            @SuppressWarnings("unchecked")
            Map<String, Object> result = (Map<String, Object>) value;
            return result;
        }

        private Object parseValue(int depth) {
            if (depth > MAX_DEPTH || ++values > MAX_VALUES || offset >= text.length()) {
                throw new InvalidRequest();
            }
            char next = text.charAt(offset);
            if (next == '{') return parseMap(depth + 1);
            if (next == '[') return parseList(depth + 1);
            if (next == '"') return parseString();
            if (next == 't' && consume("true")) return Boolean.TRUE;
            if (next == 'f' && consume("false")) return Boolean.FALSE;
            if (next == 'n' && consume("null")) return null;
            if (next == '-' || isDigit(next)) return parseNumber();
            throw new InvalidRequest();
        }

        private Map<String, Object> parseMap(int depth) {
            offset++;
            LinkedHashMap<String, Object> result = new LinkedHashMap<>();
            skipWhitespace();
            if (take('}')) return result;
            while (true) {
                skipWhitespace();
                if (offset >= text.length() || text.charAt(offset) != '"') throw new InvalidRequest();
                String key = parseString();
                if (result.containsKey(key)) throw new InvalidRequest();
                skipWhitespace();
                if (!take(':')) throw new InvalidRequest();
                skipWhitespace();
                result.put(key, parseValue(depth));
                skipWhitespace();
                if (take('}')) return result;
                if (!take(',')) throw new InvalidRequest();
            }
        }

        private List<Object> parseList(int depth) {
            offset++;
            ArrayList<Object> result = new ArrayList<>();
            skipWhitespace();
            if (take(']')) return result;
            while (true) {
                skipWhitespace();
                result.add(parseValue(depth));
                skipWhitespace();
                if (take(']')) return result;
                if (!take(',')) throw new InvalidRequest();
            }
        }

        private String parseString() {
            offset++;
            StringBuilder output = new StringBuilder();
            while (offset < text.length()) {
                char value = text.charAt(offset++);
                if (value == '"') {
                    validateSurrogates(output);
                    return output.toString();
                }
                if (value < 0x20) throw new InvalidRequest();
                if (value != '\\') {
                    output.append(value);
                    continue;
                }
                if (offset >= text.length()) throw new InvalidRequest();
                char escaped = text.charAt(offset++);
                switch (escaped) {
                    case '"': output.append('"'); break;
                    case '\\': output.append('\\'); break;
                    case '/': output.append('/'); break;
                    case 'b': output.append('\b'); break;
                    case 'f': output.append('\f'); break;
                    case 'n': output.append('\n'); break;
                    case 'r': output.append('\r'); break;
                    case 't': output.append('\t'); break;
                    case 'u': output.append(parseUnicode()); break;
                    default: throw new InvalidRequest();
                }
            }
            throw new InvalidRequest();
        }

        private char parseUnicode() {
            if (offset + 4 > text.length()) throw new InvalidRequest();
            int value = 0;
            for (int count = 0; count < 4; count++) {
                char item = text.charAt(offset++);
                int digit = item >= '0' && item <= '9' ? item - '0'
                        : item >= 'a' && item <= 'f' ? item - 'a' + 10
                        : item >= 'A' && item <= 'F' ? item - 'A' + 10 : -1;
                if (digit < 0) throw new InvalidRequest();
                value = (value << 4) | digit;
            }
            return (char) value;
        }

        private Number parseNumber() {
            int start = offset;
            take('-');
            if (take('0')) {
                if (offset < text.length() && isDigit(text.charAt(offset))) throw new InvalidRequest();
            } else {
                requireDigits();
            }
            boolean decimal = false;
            if (take('.')) {
                decimal = true;
                requireDigits();
            }
            if (take('e') || take('E')) {
                decimal = true;
                if (!take('+')) take('-');
                requireDigits();
            }
            if (decimal && !allowDecimals) throw new InvalidRequest();
            try {
                String number = text.substring(start, offset);
                if (!decimal) return Long.valueOf(number);
                double value = Double.parseDouble(number);
                if (Double.isNaN(value) || Double.isInfinite(value)) throw new InvalidRequest();
                return value;
            } catch (NumberFormatException ignored) {
                throw new InvalidRequest();
            }
        }

        private void requireDigits() {
            int start = offset;
            while (offset < text.length() && isDigit(text.charAt(offset))) offset++;
            if (start == offset) throw new InvalidRequest();
        }

        private static boolean isDigit(char value) {
            return value >= '0' && value <= '9';
        }

        private boolean consume(String value) {
            if (!text.regionMatches(offset, value, 0, value.length())) return false;
            offset += value.length();
            return true;
        }

        private boolean take(char expected) {
            if (offset < text.length() && text.charAt(offset) == expected) {
                offset++;
                return true;
            }
            return false;
        }

        private void skipWhitespace() {
            while (offset < text.length()) {
                char value = text.charAt(offset);
                if (value != ' ' && value != '\t' && value != '\r' && value != '\n') return;
                offset++;
            }
        }

        private static void validateSurrogates(CharSequence value) {
            for (int index = 0; index < value.length(); index++) {
                char item = value.charAt(index);
                if (Character.isHighSurrogate(item)) {
                    if (++index >= value.length() || !Character.isLowSurrogate(value.charAt(index))) {
                        throw new InvalidRequest();
                    }
                } else if (Character.isLowSurrogate(item)) {
                    throw new InvalidRequest();
                }
            }
        }
    }
}
