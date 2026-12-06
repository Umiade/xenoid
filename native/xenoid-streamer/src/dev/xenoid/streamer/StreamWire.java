package dev.xenoid.streamer;

import java.io.IOException;
import java.io.OutputStream;
import java.nio.ByteBuffer;

/** Raw XNDS v1 messages in the close-delimited body of GET /stream. */
final class StreamWire {
    static final int HEADER_BYTES = 20;
    static final int MAX_PAYLOAD = 4 * 1024 * 1024;
    static final int AVC_CONFIG = 1;
    static final int AVC_KEYFRAME = 2;
    static final int AVC_DELTA = 3;
    static final int OPUS_AUDIO = 4;
    static final int DISPLAY_INFO = 5;
    static final int HEARTBEAT = 6;
    private static final byte[] EMPTY = new byte[0];

    static final class Frame {
        final int type;
        final long ptsUs;
        // Ownership transfers to the frame. All subscribers share these bytes.
        final byte[] payload;

        Frame(int type, long ptsUs, byte[] payload) throws IOException {
            if (payload == null || type < AVC_CONFIG || type > HEARTBEAT || ptsUs < 0) {
                throw new IOException("stream_frame_invalid");
            }
            if (payload.length > MAX_PAYLOAD) throw new IOException("stream_frame_too_large");
            this.type = type;
            this.ptsUs = ptsUs;
            this.payload = payload;
        }

        void header(ByteBuffer out) {
            // Network byte order: 4s, u8 type, u8 flags, u16 reserved, u64 PTS us, u32 length.
            out.clear();
            out.putInt(0x584e4453).put((byte) type).put((byte) 0).putShort((short) 0)
                    .putLong(ptsUs).putInt(payload.length).flip();
        }
    }

    static Frame displayInfo(int width, int height, int rotation) throws IOException {
        // Three big-endian u32s: encoded width, height, Android rotation enum (0..3).
        byte[] payload = ByteBuffer.allocate(12).putInt(width).putInt(height)
                .putInt(rotation & 3).array();
        return new Frame(DISPLAY_INFO, timestampUs(), payload);
    }

    static Frame heartbeat() throws IOException {
        return new Frame(HEARTBEAT, timestampUs(), EMPTY);
    }

    static long timestampUs() {
        return Math.max(0L, System.nanoTime() / 1000);
    }

    static final class Size {
        final int width;
        final int height;

        Size(int width, int height) {
            this.width = width;
            this.height = height;
        }

        Size fit(int maxSize) {
            int longest = Math.max(width, height);
            if (longest <= maxSize) return this;
            return new Size(Math.max(1, (int) Math.round((double) width * maxSize / longest)),
                    Math.max(1, (int) Math.round((double) height * maxSize / longest)));
        }

        Size fitAligned(int maxSize, int widthAlign, int heightAlign) {
            Size scaled = fit(maxSize);
            int wAlign = Math.max(2, widthAlign);
            int hAlign = Math.max(2, heightAlign);
            int maxW = Math.max(wAlign, (maxSize / wAlign) * wAlign);
            int maxH = Math.max(hAlign, (maxSize / hAlign) * hAlign);
            int w = Math.max(wAlign, Math.min(maxW, ((scaled.width + wAlign / 2) / wAlign) * wAlign));
            int h = Math.max(hAlign, Math.min(maxH, ((scaled.height + hAlign / 2) / hAlign) * hAlign));
            return new Size(w, h);
        }
    }

    interface Sink {
        boolean active();
        boolean takeIdrRequest();
        void write(Frame frame) throws IOException;
    }

    interface Media {
        void screenshot(StreamRequest.Screenshot options, OutputStream output) throws Exception;
        void stream(StreamRequest.Video options, Sink sink) throws Exception;
    }

    private StreamWire() { }
}
