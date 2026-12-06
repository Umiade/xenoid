package dev.xenoid.streamer;

import java.awt.Color;
import java.awt.Graphics2D;
import java.awt.image.BufferedImage;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.util.Iterator;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import javax.imageio.IIOImage;
import javax.imageio.ImageIO;
import javax.imageio.ImageWriteParam;
import javax.imageio.ImageWriter;
import javax.imageio.stream.ImageOutputStream;

/**
 * Host-JVM contract test harness for StreamWire, StreamRequest, StreamHub, and StreamServer.
 * Lives outside native/xenoid-streamer/src and is never packaged into xenoid-streamer.jar.
 */
public final class StreamerContractHarness {
    private static final int DISPLAY_W = 1440;
    private static final int DISPLAY_H = 3120;

    private static final byte[] SAMPLE_SPS_PPS = new byte[] {
            0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0x00, 0x1f,
            0x00, 0x00, 0x00, 0x01, 0x68, (byte) 0xce, 0x3c, (byte) 0x80
    };
    private static final byte[] SAMPLE_IDR = new byte[] {
            0x00, 0x00, 0x00, 0x01, 0x65, (byte) 0x88, 0x01, 0x02, 0x03, 0x04
    };
    private static final byte[] SAMPLE_IDR_REQUESTED = new byte[] {
            0x00, 0x00, 0x00, 0x01, 0x65, (byte) 0x88, 0x49, 0x44, 0x52, 0x21
    };
    private static final byte[] SAMPLE_DELTA = new byte[] {
            0x00, 0x00, 0x00, 0x01, 0x41, (byte) 0x9a, 0x11, 0x22, 0x33
    };
    private static final byte[] SAMPLE_OPUS = new byte[] {
            (byte) 0xfc, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07
    };

    private static final class SyntheticMedia implements StreamWire.Media {
        final AtomicInteger started = new AtomicInteger();
        final AtomicInteger active = new AtomicInteger();
        final AtomicInteger stopped = new AtomicInteger();
        final AtomicInteger idrHandled = new AtomicInteger();
        final AtomicLong lastStartMs = new AtomicLong();
        final AtomicLong lastStopMs = new AtomicLong();
        final boolean oversizeScreenshot;
        final boolean quietStream;
        final Path stateFile;

        SyntheticMedia(boolean oversizeScreenshot, boolean quietStream, Path stateFile) {
            this.oversizeScreenshot = oversizeScreenshot;
            this.quietStream = quietStream;
            this.stateFile = stateFile;
        }

        private void publishState() {
            if (stateFile == null) return;
            String json = "{\"started\":" + started.get()
                    + ",\"active\":" + active.get()
                    + ",\"stopped\":" + stopped.get()
                    + ",\"idrHandled\":" + idrHandled.get()
                    + ",\"lastStartMs\":" + lastStartMs.get()
                    + ",\"lastStopMs\":" + lastStopMs.get()
                    + "}\n";
            try {
                Path tmp = stateFile.resolveSibling(stateFile.getFileName().toString() + ".tmp");
                Files.write(tmp, json.getBytes(StandardCharsets.US_ASCII));
                Files.move(tmp, stateFile, StandardCopyOption.REPLACE_EXISTING,
                        StandardCopyOption.ATOMIC_MOVE);
            } catch (IOException ignored) {
            }
        }

        @Override public void screenshot(StreamRequest.Screenshot options, OutputStream output)
                throws Exception {
            if (oversizeScreenshot) {
                byte[] chunk = new byte[64 * 1024];
                for (int i = 0; i < 66; i++) {
                    output.write(chunk);
                }
                return;
            }
            StreamWire.Size size = new StreamWire.Size(DISPLAY_W, DISPLAY_H).fit(options.maxSize);
            BufferedImage image = new BufferedImage(
                    size.width, size.height, BufferedImage.TYPE_INT_RGB);
            Graphics2D g = image.createGraphics();
            try {
                for (int y = 0; y < size.height; y += 8) {
                    int r = (y * 255) / Math.max(1, size.height);
                    int b = 255 - r;
                    g.setColor(new Color(r, (y * 3) & 0xff, b));
                    g.fillRect(0, y, size.width, 8);
                }
                g.setColor(Color.WHITE);
                g.drawRect(4, 4, Math.max(1, size.width - 9), Math.max(1, size.height - 9));
                g.drawLine(0, 0, size.width - 1, size.height - 1);
            } finally {
                g.dispose();
            }
            if (options.jpeg) {
                Iterator<ImageWriter> writers = ImageIO.getImageWritersByFormatName("jpeg");
                if (!writers.hasNext()) throw new IOException("jpeg_writer_unavailable");
                ImageWriter writer = writers.next();
                try (ImageOutputStream ios = ImageIO.createImageOutputStream(output)) {
                    writer.setOutput(ios);
                    ImageWriteParam param = writer.getDefaultWriteParam();
                    param.setCompressionMode(ImageWriteParam.MODE_EXPLICIT);
                    param.setCompressionQuality(options.quality / 100.0f);
                    writer.write(null, new IIOImage(image, null, null), param);
                } finally {
                    writer.dispose();
                }
            } else {
                if (!ImageIO.write(image, "png", output)) {
                    throw new IOException("png_write_failed");
                }
            }
        }

        @Override public void stream(StreamRequest.Video options, StreamWire.Sink sink)
                throws Exception {
            started.incrementAndGet();
            active.incrementAndGet();
            lastStartMs.set(System.currentTimeMillis());
            publishState();
            try {
                StreamWire.Size enc = new StreamWire.Size(DISPLAY_W, DISPLAY_H)
                        .fitAligned(options.maxSize, 2, 2);
                sink.write(StreamWire.displayInfo(enc.width, enc.height, 0));
                sink.write(new StreamWire.Frame(
                        StreamWire.AVC_CONFIG, StreamWire.timestampUs(), SAMPLE_SPS_PPS));
                sink.write(new StreamWire.Frame(
                        StreamWire.AVC_KEYFRAME, StreamWire.timestampUs(), SAMPLE_IDR));

                long tick = 0;
                while (sink.active()) {
                    if (sink.takeIdrRequest()) {
                        idrHandled.incrementAndGet();
                        publishState();
                        sink.write(new StreamWire.Frame(
                                StreamWire.AVC_KEYFRAME,
                                StreamWire.timestampUs(),
                                SAMPLE_IDR_REQUESTED));
                    } else if (!quietStream) {
                        sink.write(new StreamWire.Frame(
                                StreamWire.AVC_DELTA, StreamWire.timestampUs(), SAMPLE_DELTA));
                        if (options.audio && (tick % 2 == 0)) {
                            sink.write(new StreamWire.Frame(
                                    StreamWire.OPUS_AUDIO, StreamWire.timestampUs(), SAMPLE_OPUS));
                        }
                    }
                    tick++;
                    try {
                        Thread.sleep(25);
                    } catch (InterruptedException interrupted) {
                        break;
                    }
                }
            } finally {
                active.decrementAndGet();
                stopped.incrementAndGet();
                lastStopMs.set(System.currentTimeMillis());
                publishState();
            }
        }
    }

    public static void main(String[] args) throws Exception {
        if (args.length == 1 && "--self-check".equals(args[0])) {
            runUnitChecks();
            System.out.println("SELF_CHECK_OK");
            return;
        }
        int port = 0;
        long heartbeatMs = 1000;
        boolean oversizeScreenshot = false;
        boolean quietStream = false;
        Path stateFile = null;

        for (int index = 0; index < args.length; index++) {
            String flag = args[index];
            if ("--port".equals(flag) && index + 1 < args.length) {
                port = Integer.parseInt(args[++index]);
            } else if ("--heartbeat-ms".equals(flag) && index + 1 < args.length) {
                heartbeatMs = Long.parseLong(args[++index]);
            } else if ("--oversize-screenshot".equals(flag)) {
                oversizeScreenshot = true;
            } else if ("--quiet-stream".equals(flag)) {
                quietStream = true;
            } else if ("--state-file".equals(flag) && index + 1 < args.length) {
                stateFile = Paths.get(args[++index]);
            } else {
                System.err.println("invalid_arguments");
                System.exit(2);
                return;
            }
        }

        StreamRequest.Token token;
        try {
            token = StreamRequest.Token.read(System.in);
        } catch (IOException badToken) {
            System.err.println("token_unavailable");
            System.exit(1);
            return;
        }

        SyntheticMedia media = new SyntheticMedia(oversizeScreenshot, quietStream, stateFile);
        media.publishState();
        // Keep production default idle teardown (1200ms <= 2000ms SLA).
        StreamHub hub = new StreamHub(media, 1200, heartbeatMs);
        StreamServer server = new StreamServer(port, token, media, hub);
        Runtime.getRuntime().addShutdownHook(new Thread(server::close));
        System.out.println("READY 127.0.0.1:" + server.port());
        System.out.flush();
        try {
            server.serve();
        } finally {
            server.close();
        }
    }

    private static void runUnitChecks() throws Exception {
        // 1. Frame payload length cap (> 4 MiB rejected) and invalid frame type / pts rejected.
        try {
            new StreamWire.Frame(StreamWire.AVC_DELTA, 1000L, new byte[StreamWire.MAX_PAYLOAD + 1]);
            throw new AssertionError("expected stream_frame_too_large");
        } catch (IOException expected) {
            if (!"stream_frame_too_large".equals(expected.getMessage())) {
                throw new AssertionError("unexpected error: " + expected.getMessage());
            }
        }
        try {
            new StreamWire.Frame(0, 1000L, new byte[4]);
            throw new AssertionError("expected invalid frame type");
        } catch (IOException expected) {
            if (!"stream_frame_invalid".equals(expected.getMessage())) {
                throw new AssertionError("unexpected error: " + expected.getMessage());
            }
        }
        try {
            new StreamWire.Frame(StreamWire.AVC_DELTA, -1L, new byte[4]);
            throw new AssertionError("expected negative pts rejection");
        } catch (IOException expected) {
            if (!"stream_frame_invalid".equals(expected.getMessage())) {
                throw new AssertionError("unexpected error: " + expected.getMessage());
            }
        }
        // Exact 4 MiB frame allowed.
        StreamWire.Frame maxFrame = new StreamWire.Frame(
                StreamWire.AVC_KEYFRAME, 42L, new byte[StreamWire.MAX_PAYLOAD]);
        if (maxFrame.payload.length != StreamWire.MAX_PAYLOAD) {
            throw new AssertionError("max frame length mismatch");
        }

        // 2. Token strictness (32-hex and 64-hex lowercase only; readExact rejects trailing bytes).
        String hex32 = "0123456789abcdef0123456789abcdef";
        String hex64 = hex32 + "fedcba9876543210fedcba9876543210";
        StreamRequest.Token t32 = StreamRequest.Token.readExact(
                new ByteArrayInputStream((hex32 + "\n").getBytes(StandardCharsets.US_ASCII)));
        StreamRequest.Token t64 = StreamRequest.Token.readExact(
                new ByteArrayInputStream((hex64 + "\n").getBytes(StandardCharsets.US_ASCII)));
        byte[] b32 = hex32.getBytes(StandardCharsets.US_ASCII);
        byte[] b64 = hex64.getBytes(StandardCharsets.US_ASCII);
        if (!t32.matchesDirect(b32, 0, b32.length) || t32.matchesDirect(b64, 0, b64.length)) {
            throw new AssertionError("32-hex token match failure");
        }
        if (!t64.matchesDirect(b64, 0, b64.length) || t64.matchesDirect(b32, 0, b32.length)) {
            throw new AssertionError("64-hex token match failure");
        }
        t32.clear();
        if (t32.matchesDirect(b32, 0, b32.length)) {
            throw new AssertionError("cleared token still matched");
        }
        t64.clear();

        String[] badTokens = new String[] {
                "",
                "0123456789abcdef0123456789abcde\n",
                "0123456789abcdef0123456789abcdef0\n",
                "0123456789ABCDEF0123456789abcdef\n",
                "0123456789abcdef0123456789abcdeg\n",
                hex32 + "\nextra",
                hex64 + "0\n",
        };
        for (String bad : badTokens) {
            try {
                StreamRequest.Token.readExact(
                        new ByteArrayInputStream(bad.getBytes(StandardCharsets.US_ASCII)));
                throw new AssertionError("expected rejection for malformed token");
            } catch (IOException expected) {
                if (!"streamer_token_invalid".equals(expected.getMessage())) {
                    throw new AssertionError("unexpected token error: " + expected.getMessage());
                }
            }
        }
    }
}
