package dev.xenoid.streamer;

import android.media.MediaCodec;
import android.media.MediaFormat;
import android.net.LocalSocket;
import android.net.LocalSocketAddress;

import java.io.IOException;
import java.io.InputStream;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Connects to the virtual audio HAL PCM tap (/dev/socket/.xenoid_audio_tap),
 * encodes 20ms 48kHz stereo PCM16 frames to 64kbps Opus, and forwards raw
 * Opus packets into the active StreamWire.Sink. Gracefully omits audio if the
 * tap socket or Opus encoder is absent without affecting the video pipeline.
 */
final class AudioBridge implements AutoCloseable {
    static final String TAP_SOCKET_PATH = "/dev/socket/.xenoid_audio_tap";
    private static final int SAMPLE_RATE = 48000;
    private static final int CHANNEL_COUNT = 2;
    private static final int BIT_RATE = 64000;
    private static final int CHUNK_BYTES = 3840; // 20ms * 48kHz * 2ch * 2B
    private static final long FRAME_DURATION_US = 20_000L;
    private static final long MAX_PTS_DRIFT_US = 200_000L;
    private static final int READ_TIMEOUT_MS = 250;
    private static final long RETRY_DELAY_MS = 500;

    private final StreamWire.Sink sink;
    private final AtomicBoolean running = new AtomicBoolean(true);
    private volatile LocalSocket activeSocket;
    private Thread thread;

    AudioBridge(StreamWire.Sink sink) {
        this.sink = sink;
    }

    void start() {
        thread = new Thread(this::run, "xenoid-stream-audio");
        thread.setDaemon(true);
        thread.start();
    }

    @Override public void close() {
        running.set(false);
        LocalSocket socket = activeSocket;
        activeSocket = null;
        if (socket != null) {
            try { socket.close(); } catch (IOException ignored) { }
        }
        Thread worker = thread;
        if (worker != null) {
            worker.interrupt();
            try { worker.join(500); } catch (InterruptedException ignored) { }
        }
    }

    private void run() {
        MediaCodec codec = null;
        try {
            MediaCodec.BufferInfo info = new MediaCodec.BufferInfo();
            byte[] pcm = new byte[CHUNK_BYTES];
            while (running.get() && sink.active()) {
                LocalSocket socket = connectTap();
                if (socket == null) {
                    sleepBounded(RETRY_DELAY_MS);
                    continue;
                }
                if (codec == null) {
                    codec = openOpusEncoder();
                    if (codec == null) {
                        try { socket.close(); } catch (IOException ignored) { }
                        return;
                    }
                }
                activeSocket = socket;
                try {
                    pumpSocket(socket, codec, info, pcm);
                } catch (IOException ignored) {
                } finally {
                    activeSocket = null;
                    try { socket.close(); } catch (IOException ignored) { }
                }
                if (running.get() && sink.active()) {
                    sleepBounded(RETRY_DELAY_MS);
                }
            }
        } catch (Throwable ignored) {
        } finally {
            if (codec != null) {
                try { codec.stop(); } catch (Throwable ignored) { }
                try { codec.release(); } catch (Throwable ignored) { }
            }
        }
    }

    private static MediaCodec openOpusEncoder() {
        MediaCodec codec = null;
        try {
            codec = MediaCodec.createEncoderByType(MediaFormat.MIMETYPE_AUDIO_OPUS);
            MediaFormat format = MediaFormat.createAudioFormat(
                    MediaFormat.MIMETYPE_AUDIO_OPUS, SAMPLE_RATE, CHANNEL_COUNT);
            format.setInteger(MediaFormat.KEY_BIT_RATE, BIT_RATE);
            format.setInteger(MediaFormat.KEY_MAX_INPUT_SIZE, CHUNK_BYTES * 2);
            codec.configure(format, null, null, MediaCodec.CONFIGURE_FLAG_ENCODE);
            codec.start();
            return codec;
        } catch (Throwable ignored) {
            if (codec != null) {
                try { codec.release(); } catch (Throwable releaseIgnored) { }
            }
            return null;
        }
    }

    private LocalSocket connectTap() {
        LocalSocket socket = new LocalSocket(LocalSocket.SOCKET_STREAM);
        try {
            socket.connect(new LocalSocketAddress(
                    TAP_SOCKET_PATH, LocalSocketAddress.Namespace.FILESYSTEM));
            socket.setSoTimeout(READ_TIMEOUT_MS);
            return socket;
        } catch (IOException ignored) {
            try { socket.close(); } catch (IOException closeIgnored) { }
            return null;
        }
    }

    private void pumpSocket(LocalSocket socket, MediaCodec codec,
                            MediaCodec.BufferInfo info, byte[] pcm) throws IOException {
        InputStream input = socket.getInputStream();
        int filled = 0;
        long nextPtsUs = StreamWire.timestampUs();
        while (running.get() && sink.active()) {
            int read;
            try {
                read = input.read(pcm, filled, CHUNK_BYTES - filled);
            } catch (SocketTimeoutException timeout) {
                drainEncoded(codec, info, 0L);
                continue;
            }
            if (read < 0) return;
            filled += read;
            if (filled < CHUNK_BYTES) continue;
            filled = 0;
            long nowUs = StreamWire.timestampUs();
            if (Math.abs(nowUs - nextPtsUs) > MAX_PTS_DRIFT_US) {
                nextPtsUs = nowUs;
            }
            int inputIndex = codec.dequeueInputBuffer(20_000L);
            if (inputIndex >= 0) {
                ByteBuffer buffer = codec.getInputBuffer(inputIndex);
                if (buffer != null && buffer.capacity() >= CHUNK_BYTES) {
                    buffer.clear();
                    buffer.put(pcm, 0, CHUNK_BYTES);
                    codec.queueInputBuffer(inputIndex, 0, CHUNK_BYTES, nextPtsUs, 0);
                } else {
                    codec.queueInputBuffer(inputIndex, 0, 0, nextPtsUs, 0);
                }
            }
            nextPtsUs += FRAME_DURATION_US;
            drainEncoded(codec, info, 5_000L);
        }
    }

    private void drainEncoded(MediaCodec codec, MediaCodec.BufferInfo info, long initialWaitUs)
            throws IOException {
        long timeoutUs = initialWaitUs;
        while (running.get() && sink.active()) {
            int outputIndex = codec.dequeueOutputBuffer(info, timeoutUs);
            timeoutUs = 0L;
            if (outputIndex == MediaCodec.INFO_TRY_AGAIN_LATER) return;
            if (outputIndex == MediaCodec.INFO_OUTPUT_FORMAT_CHANGED) continue;
            if (outputIndex < 0) return;
            try {
                boolean config = (info.flags & MediaCodec.BUFFER_FLAG_CODEC_CONFIG) != 0;
                if (!config && info.size > 0 && info.size <= StreamWire.MAX_PAYLOAD) {
                    ByteBuffer out = codec.getOutputBuffer(outputIndex);
                    if (out != null) {
                        byte[] packet = new byte[info.size];
                        out.position(info.offset);
                        out.limit(info.offset + info.size);
                        out.get(packet);
                        long ptsUs = info.presentationTimeUs >= 0
                                ? info.presentationTimeUs
                                : StreamWire.timestampUs();
                        sink.write(new StreamWire.Frame(StreamWire.OPUS_AUDIO, ptsUs, packet));
                    }
                }
            } finally {
                codec.releaseOutputBuffer(outputIndex, false);
            }
        }
    }

    private void sleepBounded(long durationMs) {
        long deadline = System.nanoTime() + durationMs * 1_000_000L;
        while (running.get() && sink.active()) {
            long remainingMs = (deadline - System.nanoTime()) / 1_000_000L;
            if (remainingMs <= 0) return;
            try {
                Thread.sleep(Math.min(50L, remainingMs));
            } catch (InterruptedException ignored) {
                return;
            }
        }
    }
}
