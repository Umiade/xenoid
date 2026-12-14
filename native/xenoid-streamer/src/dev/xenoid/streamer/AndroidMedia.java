package dev.xenoid.streamer;

import android.media.MediaCodec;
import android.media.MediaCodecInfo;
import android.media.MediaFormat;
import android.os.Build;
import android.os.Bundle;
import android.view.Surface;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Android 13 screen capture and low-latency H.264/Opus streaming backend.
 * Runs a SurfaceControl virtual mirror display into a Baseline AVC MediaCodec
 * input surface and optionally multiplexes 64kbps Opus frames from AudioBridge.
 */
final class AndroidMedia implements StreamWire.Media {
    private static final long DEQUEUE_TIMEOUT_US = 25_000L;
    private static final long REPEAT_FRAME_AFTER_US = 100_000L;
    private static final long DISPLAY_POLL_NS = TimeUnit.MILLISECONDS.toNanos(500);
    private static final int I_FRAME_INTERVAL_SECONDS = 2;

    @Override public void screenshot(StreamRequest.Screenshot options, OutputStream output)
            throws Exception {
        DisplayBridge.captureScreenshot(options, output);
    }

    @Override public void stream(StreamRequest.Video options, StreamWire.Sink sink)
            throws Exception {
        AudioBridge audio = options.audio ? new AudioBridge(sink) : null;
        AtomicBoolean rotationDirty = new AtomicBoolean(false);
        DisplayBridge.RotationHandle rotationHandle =
                DisplayBridge.watchRotation(() -> rotationDirty.set(true));
        if (audio != null) audio.start();
        try {
            while (sink.active()) {
                DisplayBridge.DisplaySnapshot snap = DisplayBridge.queryDisplay();
                rotationDirty.set(false);
                runEpoch(options, snap, sink, rotationDirty);
            }
        } finally {
            rotationHandle.close();
            if (audio != null) audio.close();
        }
    }

    private void runEpoch(StreamRequest.Video options, DisplayBridge.DisplaySnapshot snap,
                          StreamWire.Sink sink, AtomicBoolean rotationDirty) throws Exception {
        MediaCodec codec = null;
        Surface inputSurface = null;
        DisplayBridge.MirrorHandle mirror = null;
        try {
            codec = MediaCodec.createEncoderByType(MediaFormat.MIMETYPE_VIDEO_AVC);
            StreamWire.Size target = selectEncoderSize(codec, snap, options.maxSize);
            configureEncoder(codec, target.width, target.height, options);
            inputSurface = codec.createInputSurface();
            codec.start();
            mirror = DisplayBridge.openMirrorDisplay(inputSurface, snap, target.width, target.height);

            sink.write(StreamWire.displayInfo(target.width, target.height, snap.rotation));

            MediaCodec.BufferInfo info = new MediaCodec.BufferInfo();
            byte[] lastConfig = null;
            long lastDisplayCheckNs = System.nanoTime();
            while (sink.active()) {
                if (sink.takeIdrRequest()) {
                    requestSyncFrame(codec);
                }
                long nowNs = System.nanoTime();
                if (rotationDirty.getAndSet(false) || nowNs - lastDisplayCheckNs >= DISPLAY_POLL_NS) {
                    lastDisplayCheckNs = nowNs;
                    DisplayBridge.DisplaySnapshot latest = DisplayBridge.queryDisplay();
                    if (!snap.sameGeometry(latest)) {
                        return;
                    }
                }
                int index = codec.dequeueOutputBuffer(info, DEQUEUE_TIMEOUT_US);
                if (index == MediaCodec.INFO_TRY_AGAIN_LATER) {
                    continue;
                }
                if (index == MediaCodec.INFO_OUTPUT_FORMAT_CHANGED) {
                    byte[] csd = extractCsd(codec.getOutputFormat());
                    if (csd != null && csd.length > 0 && csd.length <= StreamWire.MAX_PAYLOAD
                            && !Arrays.equals(csd, lastConfig)) {
                        lastConfig = csd;
                        sink.write(new StreamWire.Frame(
                                StreamWire.AVC_CONFIG, StreamWire.timestampUs(), csd));
                    }
                    continue;
                }
                if (index < 0) continue;

                try {
                    if (info.size <= 0 || info.size > StreamWire.MAX_PAYLOAD) {
                        continue;
                    }
                    ByteBuffer out = codec.getOutputBuffer(index);
                    if (out == null) continue;
                    byte[] payload = new byte[info.size];
                    out.position(info.offset);
                    out.limit(info.offset + info.size);
                    out.get(payload);

                    long ptsUs = info.presentationTimeUs >= 0
                            ? info.presentationTimeUs
                            : StreamWire.timestampUs();
                    int type;
                    if ((info.flags & MediaCodec.BUFFER_FLAG_CODEC_CONFIG) != 0) {
                        if (Arrays.equals(payload, lastConfig)) continue;
                        lastConfig = payload;
                        type = StreamWire.AVC_CONFIG;
                    } else if ((info.flags & MediaCodec.BUFFER_FLAG_KEY_FRAME) != 0) {
                        type = StreamWire.AVC_KEYFRAME;
                    } else {
                        type = StreamWire.AVC_DELTA;
                    }
                    sink.write(new StreamWire.Frame(type, ptsUs, payload));
                } finally {
                    codec.releaseOutputBuffer(index, false);
                }
            }
        } finally {
            if (mirror != null) {
                try { mirror.close(); } catch (Throwable ignored) { }
            }
            if (codec != null) {
                try { codec.stop(); } catch (Throwable ignored) { }
                try { codec.release(); } catch (Throwable ignored) { }
            }
            if (inputSurface != null) {
                try { inputSurface.release(); } catch (Throwable ignored) { }
            }
        }
    }

    private static StreamWire.Size selectEncoderSize(MediaCodec codec,
                                                     DisplayBridge.DisplaySnapshot snap,
                                                     int maxSize) {
        int widthAlign = 2;
        int heightAlign = 2;
        MediaCodecInfo.VideoCapabilities videoCaps = null;
        try {
            MediaCodecInfo.CodecCapabilities caps =
                    codec.getCodecInfo().getCapabilitiesForType(MediaFormat.MIMETYPE_VIDEO_AVC);
            if (caps != null) {
                videoCaps = caps.getVideoCapabilities();
                if (videoCaps != null) {
                    widthAlign = Math.max(2, videoCaps.getWidthAlignment());
                    heightAlign = Math.max(2, videoCaps.getHeightAlignment());
                }
            }
        } catch (Throwable ignored) {
        }
        StreamWire.Size size = new StreamWire.Size(snap.width, snap.height)
                .fitAligned(maxSize, widthAlign, heightAlign);
        if (videoCaps != null && !videoCaps.isSizeSupported(size.width, size.height)) {
            int clampedMax = Math.min(maxSize,
                    Math.min(videoCaps.getSupportedWidths().getUpper(),
                            videoCaps.getSupportedHeights().getUpper()));
            if (clampedMax >= 16) {
                size = new StreamWire.Size(snap.width, snap.height)
                        .fitAligned(clampedMax, widthAlign, heightAlign);
            }
        }
        return size;
    }

    private static void configureEncoder(MediaCodec codec, int width, int height,
                                         StreamRequest.Video options) {
        MediaFormat full = baseVideoFormat(width, height, options);
        full.setInteger(MediaFormat.KEY_PROFILE,
                MediaCodecInfo.CodecProfileLevel.AVCProfileBaseline);
        full.setInteger(MediaFormat.KEY_LEVEL, selectAvcLevel(width, height, options.fps));
        full.setInteger(MediaFormat.KEY_OPERATING_RATE, options.fps);
        full.setInteger(MediaFormat.KEY_PRIORITY, 0);
        if (Build.VERSION.SDK_INT >= 29) {
            full.setInteger(MediaFormat.KEY_MAX_B_FRAMES, 0);
        }
        if (Build.VERSION.SDK_INT >= 30) {
            full.setInteger(MediaFormat.KEY_LATENCY, 1);
        }
        try {
            codec.configure(full, null, null, MediaCodec.CONFIGURE_FLAG_ENCODE);
            return;
        } catch (IllegalArgumentException | MediaCodec.CodecException ignored) {
            codec.reset();
        }

        // Retry with minimal baseline configuration when a codec rejects optional profile/rate hints.
        MediaFormat fallback = baseVideoFormat(width, height, options);
        fallback.setInteger(MediaFormat.KEY_PROFILE,
                MediaCodecInfo.CodecProfileLevel.AVCProfileBaseline);
        try {
            codec.configure(fallback, null, null, MediaCodec.CONFIGURE_FLAG_ENCODE);
            return;
        } catch (IllegalArgumentException | MediaCodec.CodecException ignored) {
            codec.reset();
        }

        codec.configure(baseVideoFormat(width, height, options),
                null, null, MediaCodec.CONFIGURE_FLAG_ENCODE);
    }

    private static MediaFormat baseVideoFormat(int width, int height, StreamRequest.Video options) {
        MediaFormat format = MediaFormat.createVideoFormat(
                MediaFormat.MIMETYPE_VIDEO_AVC, width, height);
        format.setInteger(MediaFormat.KEY_COLOR_FORMAT,
                MediaCodecInfo.CodecCapabilities.COLOR_FormatSurface);
        format.setInteger(MediaFormat.KEY_BIT_RATE, options.bitrate);
        format.setInteger(MediaFormat.KEY_FRAME_RATE, options.fps);
        format.setInteger(MediaFormat.KEY_I_FRAME_INTERVAL, I_FRAME_INTERVAL_SECONDS);
        format.setFloat(MediaFormat.KEY_MAX_FPS_TO_ENCODER, (float) options.fps);
        format.setLong(MediaFormat.KEY_REPEAT_PREVIOUS_FRAME_AFTER, REPEAT_FRAME_AFTER_US);
        return format;
    }

    private static int selectAvcLevel(int width, int height, int fps) {
        long macroblocks = (long) ((width + 15) / 16) * ((height + 15) / 16);
        long mbPerSecond = macroblocks * fps;
        if (macroblocks <= 3600 && mbPerSecond <= 108000) {
            return MediaCodecInfo.CodecProfileLevel.AVCLevel31;
        }
        if (macroblocks <= 8192 && mbPerSecond <= 245760) {
            return MediaCodecInfo.CodecProfileLevel.AVCLevel41;
        }
        if (macroblocks <= 8704 && mbPerSecond <= 522240) {
            return MediaCodecInfo.CodecProfileLevel.AVCLevel42;
        }
        if (macroblocks <= 22080 && mbPerSecond <= 589824) {
            return MediaCodecInfo.CodecProfileLevel.AVCLevel5;
        }
        return MediaCodecInfo.CodecProfileLevel.AVCLevel52;
    }

    private static void requestSyncFrame(MediaCodec codec) {
        try {
            Bundle params = new Bundle();
            params.putInt(MediaCodec.PARAMETER_KEY_REQUEST_SYNC_FRAME, 0);
            codec.setParameters(params);
        } catch (Throwable ignored) {
        }
    }

    private static byte[] extractCsd(MediaFormat format) {
        if (format == null) return null;
        ByteBuffer csd0 = format.getByteBuffer("csd-0");
        ByteBuffer csd1 = format.getByteBuffer("csd-1");
        if (csd0 == null && csd1 == null) return null;
        ByteArrayOutputStream combined = new ByteArrayOutputStream(128);
        appendBuffer(combined, csd0);
        appendBuffer(combined, csd1);
        return combined.toByteArray();
    }

    private static void appendBuffer(ByteArrayOutputStream out, ByteBuffer buffer) {
        if (buffer == null) return;
        ByteBuffer slice = buffer.asReadOnlyBuffer();
        byte[] chunk = new byte[slice.remaining()];
        slice.get(chunk);
        out.write(chunk, 0, chunk.length);
    }
}
