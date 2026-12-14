package dev.xenoid.streamer;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

final class StreamHub {
    private static final int MAX_CLIENTS = 8;
    private static final int CLIENT_QUEUE_CAPACITY = 32;
    private static final int CLIENT_QUEUE_MAX_BYTES = 8 * 1024 * 1024;
    private static final long HEARTBEAT_MS = 1000;
    private static final long IDLE_TEARDOWN_MS = 1200;
    private static final byte[] STREAM_HEADERS_PREFIX = ("HTTP/1.1 200 OK\r\n"
            + "Content-Type: application/octet-stream\r\n").getBytes(StandardCharsets.US_ASCII);
    private static final byte[] STREAM_HEADERS_SUFFIX = ("Cache-Control: no-store\r\n"
            + "Connection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII);

    private final StreamWire.Media media;
    private final long idleTeardownMs;
    private final long heartbeatMs;
    private final Object producerLock = new Object();
    private Session session;
    private boolean closed;

    StreamHub(StreamWire.Media media) {
        this(media, IDLE_TEARDOWN_MS, HEARTBEAT_MS);
    }

    StreamHub(StreamWire.Media media, long idleTeardownMs, long heartbeatMs) {
        this.media = media;
        this.idleTeardownMs = idleTeardownMs;
        this.heartbeatMs = heartbeatMs;
    }

    boolean serve(Socket socket, StreamRequest request, StreamRequest.Video options,
                  byte[] responseProof) {
        Client client;
        synchronized (this) {
            if (closed) {
                StreamServer.wipe(responseProof);
                return false;
            }
            if (session != null && !session.options.equals(options) && !session.clients.isEmpty()) {
                StreamServer.wipe(responseProof);
                return false;
            }
            if (session != null && (!session.options.equals(options) || !session.alive)) {
                session.cancel();
                session = null;
            }
            if (session != null && session.clients.size() >= MAX_CLIENTS) {
                StreamServer.wipe(responseProof);
                return false;
            }
            if (session == null) {
                session = new Session(options);
                session.start();
            }
            client = new Client(socket, session, request.earlyIdr, responseProof);
            session.attach(client);
        }
        client.run();
        return true;
    }

    void close() {
        Session current;
        synchronized (this) {
            closed = true;
            current = session;
            session = null;
        }
        if (current != null) current.cancel();
    }

    private final class Session implements StreamWire.Sink {
        final StreamRequest.Video options;
        final List<Client> clients = new ArrayList<>();
        final AtomicBoolean idr = new AtomicBoolean();
        boolean alive = true;
        private volatile boolean stop;
        private long idleSinceNs;
        private static final int GOP_CACHE_MAX_DELTAS = 32;
        private static final int GOP_CACHE_MAX_BYTES = 4 * 1024 * 1024;
        private StreamWire.Frame displayInfo;
        private StreamWire.Frame avcConfig;
        private StreamWire.Frame lastKeyframe;
        private final ArrayDeque<StreamWire.Frame> gopDeltas = new ArrayDeque<>();
        private int gopCacheBytes;
        private Thread thread;

        Session(StreamRequest.Video options) {
            this.options = options;
        }

        void start() {
            thread = new Thread(this::produce, "xenoid-stream-producer");
            thread.setDaemon(true);
            thread.start();
        }

        void attach(Client client) {
            idleSinceNs = 0;
            clients.add(client);
            if (displayInfo != null) client.enqueue(displayInfo);
            if (avcConfig != null) client.enqueue(avcConfig);
            if (lastKeyframe != null) {
                client.enqueue(lastKeyframe);
                for (StreamWire.Frame delta : gopDeltas) {
                    client.enqueue(delta);
                }
            }
            if (client.initialIdr || avcConfig != null) idr.set(true);
        }

        void detach(Client client) {
            synchronized (StreamHub.this) {
                clients.remove(client);
                if (clients.isEmpty() && alive) idleSinceNs = System.nanoTime();
            }
        }

        void cancel() {
            stop = true;
            List<Client> snapshot;
            synchronized (StreamHub.this) {
                alive = false;
                snapshot = new ArrayList<>(clients);
                clients.clear();
            }
            for (Client client : snapshot) client.stop();
            if (thread != null) thread.interrupt();
        }

        @Override public boolean active() {
            if (stop) return false;
            synchronized (StreamHub.this) {
                if (!alive) return false;
                if (clients.isEmpty() && idleSinceNs > 0
                        && TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - idleSinceNs)
                                >= idleTeardownMs) {
                    alive = false;
                    if (session == this) session = null;
                    return false;
                }
                return true;
            }
        }

        @Override public boolean takeIdrRequest() {
            return idr.getAndSet(false);
        }

        @Override public void write(StreamWire.Frame frame) {
            List<Client> targets;
            synchronized (StreamHub.this) {
                if (!alive) return;
                if (frame.type == StreamWire.DISPLAY_INFO) {
                    displayInfo = frame;
                    avcConfig = null;
                    lastKeyframe = null;
                    gopDeltas.clear();
                    gopCacheBytes = 0;
                } else if (frame.type == StreamWire.AVC_CONFIG) {
                    avcConfig = frame;
                } else if (frame.type == StreamWire.AVC_KEYFRAME) {
                    lastKeyframe = frame;
                    gopDeltas.clear();
                    gopCacheBytes = frame.payload.length;
                } else if (frame.type == StreamWire.AVC_DELTA && lastKeyframe != null) {
                    if (gopDeltas.size() < GOP_CACHE_MAX_DELTAS
                            && gopCacheBytes + frame.payload.length <= GOP_CACHE_MAX_BYTES) {
                        gopDeltas.addLast(frame);
                        gopCacheBytes += frame.payload.length;
                    } else {
                        // GOP grew too large to replay cleanly; keep only latest keyframe
                        // once the next IDR arrives.
                        lastKeyframe = null;
                        gopDeltas.clear();
                        gopCacheBytes = 0;
                    }
                }
                targets = new ArrayList<>(clients);
            }
            for (Client client : targets) client.enqueue(frame);
        }

        private void produce() {
            try {
                synchronized (producerLock) {
                    if (active()) {
                        media.stream(options, this);
                    }
                }
            } catch (Throwable ignored) {
            } finally {
                List<Client> remaining;
                synchronized (StreamHub.this) {
                    alive = false;
                    if (session == this) session = null;
                    remaining = new ArrayList<>(clients);
                    clients.clear();
                }
                for (Client client : remaining) client.stop();
            }
        }
    }

    private final class Client {
        private final Socket socket;
        private final Session owner;
        final boolean initialIdr;
        private final byte[] responseProof;
        private final ArrayDeque<StreamWire.Frame> queue = new ArrayDeque<>(CLIENT_QUEUE_CAPACITY);
        private int queuedBytes;
        private final AtomicBoolean closed = new AtomicBoolean();
        // Every new subscriber waits for an IDR keyframe before accepting deltas.
        private boolean dropDeltasUntilKeyframe = true;
        private volatile Thread writerThread;

        Client(Socket socket, Session owner, boolean initialIdr, byte[] responseProof) {
            this.socket = socket;
            this.owner = owner;
            this.initialIdr = initialIdr;
            this.responseProof = responseProof;
        }

        private void evictMediaLocked(boolean evictKeyframes) {
            Iterator<StreamWire.Frame> it = queue.iterator();
            while (it.hasNext()) {
                StreamWire.Frame queued = it.next();
                if (queued.type == StreamWire.AVC_DELTA
                        || queued.type == StreamWire.OPUS_AUDIO
                        || (evictKeyframes && queued.type == StreamWire.AVC_KEYFRAME)) {
                    queuedBytes -= queued.payload.length;
                    it.remove();
                }
            }
        }

        void enqueue(StreamWire.Frame frame) {
            if (closed.get()) return;
            synchronized (queue) {
                if (closed.get()) return;
                if (frame.type == StreamWire.DISPLAY_INFO) {
                    evictMediaLocked(true);
                    dropDeltasUntilKeyframe = true;
                } else if (frame.type == StreamWire.AVC_KEYFRAME) {
                    // On backlog, shed stale queued media so the subscriber jumps
                    // cleanly to the newest IDR without disconnecting.
                    if (queue.size() >= CLIENT_QUEUE_CAPACITY
                            || queuedBytes + frame.payload.length > CLIENT_QUEUE_MAX_BYTES) {
                        evictMediaLocked(true);
                    }
                    dropDeltasUntilKeyframe = false;
                } else if (frame.type == StreamWire.AVC_DELTA && dropDeltasUntilKeyframe) {
                    return;
                }
                if (queue.size() >= CLIENT_QUEUE_CAPACITY
                        || queuedBytes + frame.payload.length > CLIENT_QUEUE_MAX_BYTES) {
                    if (frame.type == StreamWire.AVC_DELTA) {
                        evictMediaLocked(false);
                        dropDeltasUntilKeyframe = true;
                        owner.idr.set(true);
                        return;
                    }
                    if (frame.type == StreamWire.OPUS_AUDIO) {
                        return;
                    }
                    evictMediaLocked(true);
                }
                if (queue.size() >= CLIENT_QUEUE_CAPACITY * 2) {
                    stop();
                    return;
                }
                queue.addLast(frame);
                queuedBytes += frame.payload.length;
                queue.notifyAll();
            }
        }

        private StreamWire.Frame pollFrame(long timeoutMs) throws InterruptedException {
            long deadlineNs = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs);
            synchronized (queue) {
                while (queue.isEmpty() && !closed.get()) {
                    long remainingNs = deadlineNs - System.nanoTime();
                    if (remainingNs <= 0) return null;
                    long waitMs = remainingNs / 1_000_000L;
                    int waitNanos = (int) (remainingNs % 1_000_000L);
                    queue.wait(waitMs, waitNanos);
                }
                if (closed.get() || queue.isEmpty()) return null;
                StreamWire.Frame next = queue.removeFirst();
                queuedBytes -= next.payload.length;
                return next;
            }
        }

        void stop() {
            if (!closed.compareAndSet(false, true)) return;
            synchronized (queue) {
                queue.clear();
                queuedBytes = 0;
                queue.notifyAll();
            }
            try { socket.close(); } catch (IOException ignored) { }
            Thread writer = writerThread;
            if (writer != null && writer != Thread.currentThread()) writer.interrupt();
        }

        void run() {
            writerThread = Thread.currentThread();
            Thread reader = new Thread(this::readControl, "xenoid-stream-control");
            reader.setDaemon(true);
            try {
                OutputStream output = socket.getOutputStream();
                output.write(STREAM_HEADERS_PREFIX);
                StreamServer.writeProofHeader(output, responseProof);
                StreamServer.wipe(responseProof);
                output.write(STREAM_HEADERS_SUFFIX);
                output.flush();
                reader.start();
                ByteBuffer header = ByteBuffer.allocate(StreamWire.HEADER_BYTES);
                while (!closed.get()) {
                    StreamWire.Frame frame = pollFrame(heartbeatMs);
                    if (closed.get()) break;
                    if (frame == null) frame = StreamWire.heartbeat();
                    frame.header(header);
                    output.write(header.array(), 0, StreamWire.HEADER_BYTES);
                    if (frame.payload.length > 0) output.write(frame.payload);
                    output.flush();
                }
            } catch (IOException | InterruptedException ignored) {
            } finally {
                StreamServer.wipe(responseProof);
                stop();
                owner.detach(this);
                reader.interrupt();
            }
        }

        private void readControl() {
            try {
                socket.setSoTimeout(250);
                InputStream input = socket.getInputStream();
                while (!closed.get()) {
                    try {
                        int value = input.read();
                        if (value < 0) {
                            stop();
                            return;
                        }
                        if (value == 'I') {
                            owner.idr.set(true);
                        } else {
                            stop();
                            return;
                        }
                    } catch (SocketTimeoutException ignored) {
                    }
                }
            } catch (IOException ignored) {
                stop();
            }
        }
    }
}
