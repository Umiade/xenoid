package dev.xenoid.streamer;

import android.os.Process;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import android.system.StructStat;

import java.io.FileDescriptor;
import java.io.FileInputStream;
import java.io.IOException;

/**
 * Standalone Android 13 screen/audio streamer entrypoint.
 *
 * Launches under /system/bin/xenoid-app-process, drops root privileges to
 * UID/GID 1000 (system), reads the 32- or 64-hex authentication token from
 * stdin or a strict 0600 1000:1000 --token-file (unlinked before binding),
 * and serves authenticated loopback-only HTTP endpoints on 127.0.0.1.
 */
public final class StreamerMain {
    static final int DEFAULT_PORT = 18768;

    private static final class Options {
        final int port;
        final String tokenFile;

        Options(int port, String tokenFile) {
            this.port = port;
            this.tokenFile = tokenFile;
        }
    }

    public static void main(String[] args) {
        Options options;
        try {
            options = parseArgs(args);
        } catch (IllegalArgumentException badArgs) {
            System.err.println("invalid_arguments");
            System.exit(2);
            return;
        }

        StreamRequest.Token token;
        try {
            if (options.tokenFile != null) {
                // Open, validate (S_ISREG, O_NOFOLLOW, 0600, 1000:1000, nlink=1), read,
                // and unlink while root so root-owned 0700 staging directories work.
                token = readAndUnlinkTokenFile(options.tokenFile);
            } else {
                dropToSystemUid();
                token = StreamRequest.Token.read(System.in);
                try { System.in.close(); } catch (IOException ignored) { }
            }
        } catch (Exception tokenFailure) {
            System.err.println("token_unavailable");
            System.exit(1);
            return;
        }

        try {
            dropToSystemUid();
        } catch (Exception privilegeFailure) {
            token.clear();
            System.err.println("privilege_drop_failed");
            System.exit(1);
            return;
        }

        AndroidMedia media = new AndroidMedia();
        StreamHub hub = new StreamHub(media);
        StreamServer server = null;
        try {
            server = new StreamServer(options.port, token, media, hub);
            final StreamServer activeServer = server;
            Runtime.getRuntime().addShutdownHook(new Thread(activeServer::close,
                    "xenoid-streamer-shutdown"));
            server.serve();
        } catch (Exception startupFailure) {
            if (server != null) {
                server.close();
            } else {
                hub.close();
                token.clear();
            }
            System.err.println("streamer_failed");
            System.exit(1);
        } finally {
            if (server != null) server.close();
        }
    }

    private static Options parseArgs(String[] args) {
        int port = DEFAULT_PORT;
        boolean portSeen = false;
        String tokenFile = null;
        if (args != null) {
            for (int index = 0; index < args.length; index++) {
                String flag = args[index];
                if ("--port".equals(flag)) {
                    if (portSeen || index + 1 >= args.length) {
                        throw new IllegalArgumentException();
                    }
                    port = parsePort(args[++index]);
                    portSeen = true;
                } else if ("--token-file".equals(flag)) {
                    if (tokenFile != null || index + 1 >= args.length) {
                        throw new IllegalArgumentException();
                    }
                    tokenFile = validateTokenFilePath(args[++index]);
                } else {
                    throw new IllegalArgumentException();
                }
            }
        }
        return new Options(port, tokenFile);
    }

    private static int parsePort(String raw) {
        if (raw == null || raw.isEmpty() || raw.length() > 5) {
            throw new IllegalArgumentException();
        }
        if (raw.length() > 1 && raw.charAt(0) == '0') {
            throw new IllegalArgumentException();
        }
        int value = 0;
        for (int index = 0; index < raw.length(); index++) {
            char ch = raw.charAt(index);
            if (ch < '0' || ch > '9') throw new IllegalArgumentException();
            value = value * 10 + (ch - '0');
        }
        if (value < 1 || value > 65535) {
            throw new IllegalArgumentException();
        }
        return value;
    }

    private static String validateTokenFilePath(String path) {
        if (path == null || path.length() < 2 || path.length() > 512 || !path.startsWith("/")) {
            throw new IllegalArgumentException();
        }
        for (int index = 0; index < path.length(); index++) {
            char ch = path.charAt(index);
            if (ch < 0x21 || ch > 0x7e) throw new IllegalArgumentException();
        }
        for (String segment : path.split("/", -1)) {
            if ("..".equals(segment) || ".".equals(segment)) {
                throw new IllegalArgumentException();
            }
        }
        return path;
    }

    private static void dropToSystemUid() throws ErrnoException, IOException {
        if (Os.getuid() == Process.ROOT_UID) {
            Os.setgid(Process.SYSTEM_UID);
            Os.setuid(Process.SYSTEM_UID);
        }
        if (Os.getuid() != Process.SYSTEM_UID || Os.getgid() != Process.SYSTEM_UID) {
            throw new IOException("unexpected_uid");
        }
    }

    private static StreamRequest.Token readAndUnlinkTokenFile(String path)
            throws ErrnoException, IOException {
        int uid = Os.getuid();
        if (uid != Process.ROOT_UID && uid != Process.SYSTEM_UID) {
            throw new IOException("unexpected_uid");
        }
        StructStat before = Os.lstat(path);
        if (!validTokenStat(before)) {
            throw new IOException("token_file_invalid");
        }
        FileDescriptor fd = Os.open(path, OsConstants.O_RDONLY | OsConstants.O_NOFOLLOW, 0);
        boolean verifiedOwned = false;
        try {
            StructStat opened = Os.fstat(fd);
            if (!validTokenStat(opened)
                    || opened.st_dev != before.st_dev
                    || opened.st_ino != before.st_ino
                    || opened.st_size != before.st_size) {
                throw new IOException("token_file_invalid");
            }
            verifiedOwned = true;
            try (FileInputStream stream = new FileInputStream(fd)) {
                fd = null;
                return StreamRequest.Token.readExact(stream);
            }
        } finally {
            if (fd != null) {
                try { Os.close(fd); } catch (ErrnoException ignored) { }
            }
            if (verifiedOwned) {
                Os.remove(path);
            }
        }
    }

    private static boolean validTokenStat(StructStat stat) {
        return OsConstants.S_ISREG(stat.st_mode)
                && (stat.st_mode & 07777) == 0600
                && stat.st_uid == Process.SYSTEM_UID
                && stat.st_gid == Process.SYSTEM_UID
                && stat.st_nlink == 1
                && stat.st_size >= StreamRequest.Token.MIN_LENGTH
                && stat.st_size <= StreamRequest.Token.MAX_LENGTH + 1;
    }

    private StreamerMain() { }
}
