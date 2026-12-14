package dev.xenoid.streamer;

import android.app.UiAutomation;
import android.content.Context;
import android.graphics.Bitmap;
import android.graphics.Rect;
import android.hardware.HardwareBuffer;
import android.hardware.display.DisplayManager;
import android.hardware.display.VirtualDisplay;
import android.os.Binder;
import android.os.HandlerThread;
import android.os.IBinder;
import android.os.Looper;
import android.os.Parcel;
import android.view.Surface;

import dalvik.system.PathClassLoader;

import java.io.IOException;
import java.io.OutputStream;
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;

final class DisplayBridge {
    private static final int DEFAULT_WIDTH = 1440;
    private static final int DEFAULT_HEIGHT = 3120;
    private static final int DEFAULT_DENSITY_DPI = 560;
    private static final int VIRTUAL_DISPLAY_FLAG_AUTO_MIRROR = 16;
    private static final int UI_AUTOMATION_FLAG_DONT_USE_ACCESSIBILITY = 2;
    private static final String ROTATION_WATCHER_DESCRIPTOR = "android.view.IRotationWatcher";
    private static final String SERVICES_JAR_PATH = "/system/framework/services.jar";
    private static volatile Class<?> sDisplayControlClass;
    private static volatile boolean sDisplayControlAttempted;

    static final class DisplaySnapshot {
        final int width;
        final int height;
        final int rotation;
        final int layerStack;
        final int densityDpi;

        DisplaySnapshot(int width, int height, int rotation, int layerStack, int densityDpi) {
            this.width = width;
            this.height = height;
            this.rotation = rotation & 3;
            this.layerStack = layerStack;
            this.densityDpi = densityDpi > 0 ? densityDpi : DEFAULT_DENSITY_DPI;
        }

        boolean sameGeometry(DisplaySnapshot other) {
            return other != null && width == other.width && height == other.height
                    && rotation == other.rotation && layerStack == other.layerStack;
        }
    }

    interface MirrorHandle extends AutoCloseable {
        @Override void close();
    }

    interface RotationHandle extends AutoCloseable {
        @Override void close();
    }

    static DisplaySnapshot queryDisplay() {
        DisplaySnapshot fromService = queryDisplayFromService();
        if (fromService != null) return fromService;
        DisplaySnapshot fromGlobal = queryDisplayFromGlobal();
        if (fromGlobal != null) return fromGlobal;
        DisplaySnapshot fromSurfaceControl = queryDisplayFromSurfaceControl();
        if (fromSurfaceControl != null) return fromSurfaceControl;
        return new DisplaySnapshot(DEFAULT_WIDTH, DEFAULT_HEIGHT, 0, 0, DEFAULT_DENSITY_DPI);
    }

    static void captureScreenshot(StreamRequest.Screenshot options, OutputStream output)
            throws Exception {
        DisplaySnapshot snap = queryDisplay();
        StreamWire.Size target = new StreamWire.Size(snap.width, snap.height).fit(options.maxSize);
        Bitmap bitmap = null;
        try {
            try {
                bitmap = captureViaScreenCapture(snap, target);
            } catch (ReflectiveOperationException | LinkageError | SecurityException
                     | IOException ignored) {
                bitmap = null;
            }
            if (bitmap == null) {
                try {
                    bitmap = captureViaSurfaceControl(snap, target);
                } catch (ReflectiveOperationException | LinkageError | SecurityException
                         | IOException ignored) {
                    bitmap = null;
                }
            }
            if (bitmap == null) {
                bitmap = captureViaUiAutomation(target);
            }
            if (bitmap == null) {
                throw new IOException("screenshot_capture_failed");
            }
            Bitmap.CompressFormat format = options.jpeg
                    ? Bitmap.CompressFormat.JPEG
                    : Bitmap.CompressFormat.PNG;
            if (!bitmap.compress(format, options.quality, output)) {
                throw new IOException("screenshot_encode_failed");
            }
        } finally {
            if (bitmap != null && !bitmap.isRecycled()) {
                bitmap.recycle();
            }
        }
    }

    static MirrorHandle openMirrorDisplay(Surface surface, DisplaySnapshot snap, int encW, int encH)
            throws Exception {
        try {
            return openViaSurfaceControl(surface, snap, encW, encH);
        } catch (ReflectiveOperationException | LinkageError | SecurityException
                 | UnsupportedOperationException surfaceControlFailure) {
            try {
                return openViaDisplayManager(surface, snap, encW, encH);
            } catch (Exception | LinkageError displayManagerFailure) {
                try {
                    return openViaDisplayControl(surface, snap, encW, encH);
                } catch (Throwable displayControlFailure) {
                    if (displayManagerFailure instanceof Exception) {
                        throw (Exception) displayManagerFailure;
                    }
                    throw new IOException("mirror_display_unavailable", displayManagerFailure);
                }
            }
        }
    }

    static RotationHandle watchRotation(Runnable onRotationChanged) {
        try {
            Class<?> serviceManager = Class.forName("android.os.ServiceManager");
            IBinder binder = (IBinder) serviceManager.getMethod("getService", String.class)
                    .invoke(null, "window");
            if (binder == null) return () -> { };
            Class<?> stub = Class.forName("android.view.IWindowManager$Stub");
            Object wm = stub.getMethod("asInterface", IBinder.class).invoke(null, binder);
            if (wm == null) return () -> { };
            Class<?> watcherIface = Class.forName(ROTATION_WATCHER_DESCRIPTOR);
            Binder watcherBinder = new Binder() {
                @Override protected boolean onTransact(int code, Parcel data, Parcel reply,
                                                       int flags) {
                    if (code == IBinder.FIRST_CALL_TRANSACTION) {
                        data.enforceInterface(ROTATION_WATCHER_DESCRIPTOR);
                        data.readInt();
                        onRotationChanged.run();
                        return true;
                    }
                    try {
                        return super.onTransact(code, data, reply, flags);
                    } catch (android.os.RemoteException ignored) {
                        return false;
                    }
                }
            };
            Object proxy = Proxy.newProxyInstance(
                    watcherIface.getClassLoader(),
                    new Class<?>[] { watcherIface },
                    (target, method, args) -> {
                        if ("asBinder".equals(method.getName())) return watcherBinder;
                        if ("onRotationChanged".equals(method.getName())) {
                            onRotationChanged.run();
                            return null;
                        }
                        return null;
                    });
            Method watch = wm.getClass().getMethod("watchRotation", watcherIface, int.class);
            Method remove = wm.getClass().getMethod("removeRotationWatcher", watcherIface);
            watch.invoke(wm, proxy, 0);
            return () -> {
                try { remove.invoke(wm, proxy); } catch (Throwable ignored) { }
            };
        } catch (Throwable ignored) {
            return () -> { };
        }
    }

    private static Method findMethod(Class<?> cls, String name, Class<?>... parameterTypes) {
        try {
            return cls.getMethod(name, parameterTypes);
        } catch (NoSuchMethodException ignored) {
            return null;
        }
    }

    private static synchronized Class<?> loadDisplayControl() {
        if (sDisplayControlAttempted) {
            return sDisplayControlClass;
        }
        sDisplayControlAttempted = true;
        Class<?> cls = null;
        ClassLoader loader = null;
        try {
            cls = Class.forName("com.android.server.display.DisplayControl");
            loader = cls.getClassLoader();
        } catch (ClassNotFoundException ignored) {
        } catch (Throwable ignored) {
            return null;
        }
        if (cls == null) {
            loader = createServicesClassLoader();
            if (loader != null) {
                try {
                    cls = loader.loadClass("com.android.server.display.DisplayControl");
                } catch (Throwable ignored) {
                    cls = null;
                }
            }
        }
        if (cls == null) {
            return null;
        }
        loadAndroidServersLibrary(cls, loader);
        sDisplayControlClass = cls;
        return cls;
    }

    private static ClassLoader createServicesClassLoader() {
        ClassLoader parent = ClassLoader.getSystemClassLoader();
        try {
            Class<?> factory = Class.forName("com.android.internal.os.ClassLoaderFactory");
            Method create = factory.getMethod(
                    "createClassLoader",
                    String.class, String.class, String.class,
                    ClassLoader.class, int.class, boolean.class, String.class);
            Object loader = create.invoke(
                    null, SERVICES_JAR_PATH, null, null, parent, 0, Boolean.TRUE, null);
            if (loader instanceof ClassLoader) {
                return (ClassLoader) loader;
            }
        } catch (Throwable ignored) {
        }
        try {
            return new PathClassLoader(SERVICES_JAR_PATH, parent);
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static void loadAndroidServersLibrary(Class<?> displayControlClass,
                                                  ClassLoader servicesLoader) {
        Runtime runtime = Runtime.getRuntime();
        try {
            Method loadLibrary0 = Runtime.class.getDeclaredMethod(
                    "loadLibrary0", Class.class, String.class);
            loadLibrary0.setAccessible(true);
            loadLibrary0.invoke(runtime, displayControlClass, "android_servers");
            return;
        } catch (NoSuchMethodException ignored) {
        } catch (Throwable ignored) {
        }
        if (servicesLoader != null) {
            try {
                Method loadLibrary0 = Runtime.class.getDeclaredMethod(
                        "loadLibrary0", ClassLoader.class, String.class);
                loadLibrary0.setAccessible(true);
                loadLibrary0.invoke(runtime, servicesLoader, "android_servers");
                return;
            } catch (NoSuchMethodException ignored) {
            } catch (Throwable ignored) {
            }
            try {
                Method loadLibrary0 = Runtime.class.getDeclaredMethod(
                        "loadLibrary0", ClassLoader.class, Class.class, String.class);
                loadLibrary0.setAccessible(true);
                loadLibrary0.invoke(runtime, servicesLoader, displayControlClass,
                        "android_servers");
                return;
            } catch (NoSuchMethodException ignored) {
            } catch (Throwable ignored) {
            }
        }
        try {
            System.loadLibrary("android_servers");
        } catch (UnsatisfiedLinkError | SecurityException ignored) {
        }
    }

    private static Long getPrimaryDisplayId(Class<?> surfaceControl) {
        try {
            Method getIds = surfaceControl.getMethod("getPhysicalDisplayIds");
            long[] ids = (long[]) getIds.invoke(null);
            if (ids != null && ids.length > 0) return ids[0];
        } catch (ReflectiveOperationException | LinkageError ignored) {
        }
        try {
            Method getPrimaryId = surfaceControl.getMethod("getPrimaryPhysicalDisplayId");
            Object id = getPrimaryId.invoke(null);
            if (id instanceof Long) return (Long) id;
        } catch (ReflectiveOperationException | LinkageError ignored) {
        }
        Class<?> displayControl = loadDisplayControl();
        if (displayControl != null) {
            try {
                Method getIds = displayControl.getMethod("getPhysicalDisplayIds");
                long[] ids = (long[]) getIds.invoke(null);
                if (ids != null && ids.length > 0) return ids[0];
            } catch (ReflectiveOperationException | LinkageError ignored) {
            }
        }
        return null;
    }

    private static IBinder getPrimaryDisplayToken(Class<?> surfaceControl) {
        try {
            Method getIds = surfaceControl.getMethod("getPhysicalDisplayIds");
            long[] ids = (long[]) getIds.invoke(null);
            if (ids != null && ids.length > 0) {
                Method getToken = surfaceControl.getMethod("getPhysicalDisplayToken", long.class);
                IBinder token = (IBinder) getToken.invoke(null, ids[0]);
                if (token != null) return token;
            }
        } catch (ReflectiveOperationException | LinkageError ignored) {
        }
        try {
            Method getPrimaryId = surfaceControl.getMethod("getPrimaryPhysicalDisplayId");
            long primaryId = (Long) getPrimaryId.invoke(null);
            Method getToken = surfaceControl.getMethod("getPhysicalDisplayToken", long.class);
            IBinder token = (IBinder) getToken.invoke(null, primaryId);
            if (token != null) return token;
        } catch (ReflectiveOperationException | LinkageError ignored) {
        }
        try {
            Method getInternal = surfaceControl.getMethod("getInternalDisplayToken");
            IBinder token = (IBinder) getInternal.invoke(null);
            if (token != null) return token;
        } catch (ReflectiveOperationException | LinkageError ignored) {
        }
        Class<?> displayControl = loadDisplayControl();
        if (displayControl != null) {
            try {
                Method getIds = displayControl.getMethod("getPhysicalDisplayIds");
                long[] ids = (long[]) getIds.invoke(null);
                if (ids != null && ids.length > 0) {
                    Method getToken = displayControl.getMethod(
                            "getPhysicalDisplayToken", long.class);
                    IBinder token = (IBinder) getToken.invoke(null, ids[0]);
                    if (token != null) return token;
                }
            } catch (ReflectiveOperationException | LinkageError ignored) {
            }
        }
        return null;
    }

    private static Bitmap captureViaScreenCapture(DisplaySnapshot snap, StreamWire.Size target)
            throws Exception {
        Class<?> screenCapture = Class.forName("android.window.ScreenCapture");
        Class<?> surfaceControl = Class.forName("android.view.SurfaceControl");
        IBinder token = getPrimaryDisplayToken(surfaceControl);
        if (token == null) {
            throw new IOException("display_token_unavailable");
        }
        return captureDisplayWithBuilder(
                screenCapture,
                "android.window.ScreenCapture$DisplayCaptureArgs",
                "android.window.ScreenCapture$DisplayCaptureArgs$Builder",
                token, snap, target);
    }

    private static Bitmap captureViaSurfaceControl(DisplaySnapshot snap, StreamWire.Size target)
            throws Exception {
        Class<?> surfaceControl = Class.forName("android.view.SurfaceControl");
        IBinder token = getPrimaryDisplayToken(surfaceControl);
        if (token == null) {
            throw new IOException("display_token_unavailable");
        }
        return captureDisplayWithBuilder(
                surfaceControl,
                "android.view.SurfaceControl$DisplayCaptureArgs",
                "android.view.SurfaceControl$DisplayCaptureArgs$Builder",
                token, snap, target);
    }

    private static Bitmap captureDisplayWithBuilder(
            Class<?> captureClass, String argsClassName, String builderClassName,
            IBinder token, DisplaySnapshot snap, StreamWire.Size target) throws Exception {
        Class<?> argsClass = Class.forName(argsClassName);
        Class<?> builderClass = Class.forName(builderClassName);
        Constructor<?> builderCtor = builderClass.getConstructor(IBinder.class);
        Method setDisplayToken = findMethod(builderClass, "setDisplayToken", IBinder.class);
        Method setSourceCrop = findMethod(builderClass, "setSourceCrop", Rect.class);
        Method setSize = builderClass.getMethod("setSize", int.class, int.class);
        Method setCaptureSecureLayers = findMethod(
                builderClass, "setCaptureSecureLayers", boolean.class);
        Method build = builderClass.getMethod("build");
        Method captureDisplay = captureClass.getMethod("captureDisplay", argsClass);

        Object shot = invokeCapture(builderCtor, setDisplayToken, setSourceCrop, setSize,
                setCaptureSecureLayers, build, captureDisplay, token,
                new Rect(0, 0, snap.width, snap.height), target.width, target.height);
        if (shot == null) {
            shot = invokeCapture(builderCtor, setDisplayToken, null, setSize,
                    setCaptureSecureLayers, build, captureDisplay, token, null,
                    target.width, target.height);
        }
        if (shot == null) {
            throw new IOException("capture_display_returned_null");
        }
        return extractSoftwareBitmap(shot, target);
    }

    private static Object invokeCapture(Constructor<?> builderCtor, Method setDisplayToken,
                                        Method setSourceCrop, Method setSize,
                                        Method setCaptureSecureLayers, Method build,
                                        Method captureDisplay, IBinder token, Rect crop,
                                        int width, int height) throws Exception {
        Object builder = builderCtor.newInstance(token);
        if (setDisplayToken != null) {
            setDisplayToken.invoke(builder, token);
        }
        if (setSourceCrop != null && crop != null) {
            setSourceCrop.invoke(builder, crop);
        }
        setSize.invoke(builder, width, height);
        if (setCaptureSecureLayers != null) {
            setCaptureSecureLayers.invoke(builder, Boolean.TRUE);
        }
        Object args = build.invoke(builder);
        return captureDisplay.invoke(null, args);
    }

    private static Bitmap extractSoftwareBitmap(Object shot, StreamWire.Size target)
            throws Exception {
        Bitmap raw = null;
        Bitmap software = null;
        HardwareBuffer hardwareBuffer = null;
        try {
            Method asBitmap = shot.getClass().getMethod("asBitmap");
            raw = (Bitmap) asBitmap.invoke(shot);
            try {
                Method getBuffer = shot.getClass().getMethod("getHardwareBuffer");
                hardwareBuffer = (HardwareBuffer) getBuffer.invoke(shot);
            } catch (ReflectiveOperationException ignored) {
            }
            if (raw == null) return null;
            if (raw.getConfig() == Bitmap.Config.HARDWARE) {
                software = raw.copy(Bitmap.Config.ARGB_8888, false);
                raw.recycle();
                raw = null;
            } else {
                software = raw;
                raw = null;
            }
            if (software == null) return null;
            Bitmap result = scaleIfNeeded(software, target);
            software = null;
            return result;
        } finally {
            if (raw != null && !raw.isRecycled()) {
                raw.recycle();
            }
            if (software != null && !software.isRecycled()) {
                software.recycle();
            }
            if (hardwareBuffer != null) {
                try { hardwareBuffer.close(); } catch (Throwable ignored) { }
            }
        }
    }

    private static Bitmap captureViaUiAutomation(StreamWire.Size target) throws Exception {
        HandlerThread thread = new HandlerThread("xenoid-uiauto");
        thread.start();
        UiAutomation automation = null;
        try {
            Class<?> connImpl = Class.forName("android.app.UiAutomationConnection");
            Class<?> connIface = Class.forName("android.app.IUiAutomationConnection");
            Object connection = connImpl.getConstructor().newInstance();
            Constructor<UiAutomation> ctor = UiAutomation.class.getConstructor(
                    Looper.class, connIface);
            automation = ctor.newInstance(thread.getLooper(), connection);
            Method connect = UiAutomation.class.getMethod("connect", int.class);
            connect.invoke(automation, UI_AUTOMATION_FLAG_DONT_USE_ACCESSIBILITY);
            Bitmap raw = automation.takeScreenshot();
            if (raw == null) return null;
            Bitmap software = raw.getConfig() == Bitmap.Config.HARDWARE
                    ? raw.copy(Bitmap.Config.ARGB_8888, false)
                    : raw;
            if (software != raw) raw.recycle();
            if (software == null) return null;
            return scaleIfNeeded(software, target);
        } finally {
            if (automation != null) {
                try {
                    UiAutomation.class.getMethod("disconnect").invoke(automation);
                } catch (Throwable ignored) {
                }
            }
            thread.quitSafely();
        }
    }

    private static Bitmap scaleIfNeeded(Bitmap bitmap, StreamWire.Size target) {
        if (bitmap.getWidth() == target.width && bitmap.getHeight() == target.height) {
            return bitmap;
        }
        StreamWire.Size fitted = new StreamWire.Size(bitmap.getWidth(), bitmap.getHeight())
                .fit(Math.max(target.width, target.height));
        Bitmap scaled = Bitmap.createScaledBitmap(bitmap, fitted.width, fitted.height, true);
        if (scaled != bitmap) bitmap.recycle();
        return scaled;
    }

    private static MirrorHandle openViaSurfaceControl(Surface surface, DisplaySnapshot snap,
                                                      int encW, int encH) throws Exception {
        Class<?> sc = Class.forName("android.view.SurfaceControl");
        Method createDisplay = sc.getMethod("createDisplay", String.class, boolean.class);
        Method destroyDisplay = sc.getMethod("destroyDisplay", IBinder.class);
        Method openTransaction = sc.getMethod("openTransaction");
        Method closeTransaction = sc.getMethod("closeTransaction");
        Method setDisplaySurface = sc.getMethod("setDisplaySurface", IBinder.class, Surface.class);
        Method setDisplayProjection = sc.getMethod("setDisplayProjection",
                IBinder.class, int.class, Rect.class, Rect.class);
        Method setDisplayLayerStack = sc.getMethod("setDisplayLayerStack",
                IBinder.class, int.class);

        IBinder display = null;
        try {
            display = (IBinder) createDisplay.invoke(null, "xenoid-stream", Boolean.TRUE);
        } catch (InvocationTargetException ignored) {
        }
        if (display == null) {
            display = (IBinder) createDisplay.invoke(null, "xenoid-stream", Boolean.FALSE);
        }
        if (display == null) {
            throw new IOException("create_display_failed");
        }
        final IBinder displayToken = display;
        boolean configured = false;
        try {
            openTransaction.invoke(null);
            try {
                setDisplaySurface.invoke(null, displayToken, surface);
                setDisplayProjection.invoke(null, displayToken, 0,
                        new Rect(0, 0, snap.width, snap.height),
                        new Rect(0, 0, encW, encH));
                setDisplayLayerStack.invoke(null, displayToken, snap.layerStack);
                configured = true;
            } finally {
                closeTransaction.invoke(null);
            }
        } finally {
            if (!configured) {
                try { destroyDisplay.invoke(null, displayToken); } catch (Throwable ignored) { }
            }
        }
        return () -> {
            try { destroyDisplay.invoke(null, displayToken); } catch (Throwable ignored) { }
        };
    }

    private static MirrorHandle openViaDisplayManager(Surface surface, DisplaySnapshot snap,
                                                      int encW, int encH) throws Exception {
        Exception contextFailure = null;
        try {
            if (Looper.getMainLooper() == null) {
                Looper.prepareMainLooper();
            }
            Class<?> activityThreadClass = Class.forName("android.app.ActivityThread");
            Object thread = null;
            Method currentThread = findMethod(activityThreadClass, "currentActivityThread");
            if (currentThread != null) {
                thread = currentThread.invoke(null);
            }
            if (thread == null) {
                thread = activityThreadClass.getMethod("systemMain").invoke(null);
            }
            Context context = (Context) activityThreadClass.getMethod("getSystemContext")
                    .invoke(thread);
            DisplayManager manager = context != null
                    ? context.getSystemService(DisplayManager.class)
                    : null;
            if (manager == null) {
                throw new IOException("display_manager_unavailable");
            }
            VirtualDisplay virtualDisplay = manager.createVirtualDisplay(
                    "xenoid-stream", encW, encH, snap.densityDpi, surface,
                    VIRTUAL_DISPLAY_FLAG_AUTO_MIRROR);
            if (virtualDisplay != null) {
                return virtualDisplay::release;
            }
            contextFailure = new IOException("virtual_display_create_failed");
        } catch (Exception failure) {
            contextFailure = failure;
        }
        try {
            Method staticCreate = DisplayManager.class.getMethod(
                    "createVirtualDisplay",
                    String.class, int.class, int.class, int.class, Surface.class);
            VirtualDisplay virtualDisplay = (VirtualDisplay) staticCreate.invoke(
                    null, "xenoid-stream", encW, encH, 0, surface);
            if (virtualDisplay != null) {
                return virtualDisplay::release;
            }
        } catch (ReflectiveOperationException | LinkageError | RuntimeException ignored) {
        }
        throw contextFailure != null
                ? contextFailure
                : new IOException("virtual_display_create_failed");
    }

    private static MirrorHandle openViaDisplayControl(Surface surface, DisplaySnapshot snap,
                                                      int encW, int encH) throws Exception {
        Class<?> displayControl = loadDisplayControl();
        if (displayControl == null) {
            throw new IOException("display_control_unavailable");
        }
        Method createVirtualDisplay = displayControl.getMethod(
                "createVirtualDisplay", String.class, boolean.class);
        Method destroyVirtualDisplay = displayControl.getMethod(
                "destroyVirtualDisplay", IBinder.class);
        Class<?> txClass = Class.forName("android.view.SurfaceControl$Transaction");
        Constructor<?> txCtor = txClass.getConstructor();
        Method setDisplaySurface = txClass.getMethod(
                "setDisplaySurface", IBinder.class, Surface.class);
        Method setDisplayProjection = txClass.getMethod(
                "setDisplayProjection", IBinder.class, int.class, Rect.class, Rect.class);
        Method setDisplayLayerStack = txClass.getMethod(
                "setDisplayLayerStack", IBinder.class, int.class);
        Method apply = txClass.getMethod("apply");
        Method closeTx = findMethod(txClass, "close");

        IBinder display = null;
        try {
            display = (IBinder) createVirtualDisplay.invoke(null, "xenoid-stream", Boolean.TRUE);
        } catch (InvocationTargetException ignored) {
        }
        if (display == null) {
            display = (IBinder) createVirtualDisplay.invoke(null, "xenoid-stream", Boolean.FALSE);
        }
        if (display == null) {
            throw new IOException("create_virtual_display_failed");
        }
        final IBinder displayToken = display;
        boolean configured = false;
        Object tx = txCtor.newInstance();
        try {
            setDisplaySurface.invoke(tx, displayToken, surface);
            setDisplayProjection.invoke(tx, displayToken, 0,
                    new Rect(0, 0, snap.width, snap.height),
                    new Rect(0, 0, encW, encH));
            setDisplayLayerStack.invoke(tx, displayToken, snap.layerStack);
            apply.invoke(tx);
            configured = true;
        } finally {
            if (closeTx != null) {
                try { closeTx.invoke(tx); } catch (Throwable ignored) { }
            }
            if (!configured) {
                try {
                    destroyVirtualDisplay.invoke(null, displayToken);
                } catch (Throwable ignored) {
                }
            }
        }
        return () -> {
            try { destroyVirtualDisplay.invoke(null, displayToken); } catch (Throwable ignored) { }
        };
    }

    private static DisplaySnapshot queryDisplayFromService() {
        try {
            Class<?> serviceManager = Class.forName("android.os.ServiceManager");
            IBinder binder = (IBinder) serviceManager.getMethod("getService", String.class)
                    .invoke(null, "display");
            if (binder == null) return null;
            Class<?> stub = Class.forName("android.hardware.display.IDisplayManager$Stub");
            Object service = stub.getMethod("asInterface", IBinder.class).invoke(null, binder);
            if (service == null) return null;
            Object info = service.getClass().getMethod("getDisplayInfo", int.class)
                    .invoke(service, 0);
            return snapshotFromDisplayInfo(info);
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static DisplaySnapshot queryDisplayFromGlobal() {
        try {
            Class<?> dmgClass = Class.forName("android.hardware.display.DisplayManagerGlobal");
            try {
                dmgClass.getMethod("invalidateLocalDisplayInfoCaches").invoke(null);
            } catch (Throwable ignored) {
            }
            Object dmg = dmgClass.getMethod("getInstance").invoke(null);
            if (dmg == null) return null;
            Object info = dmgClass.getMethod("getDisplayInfo", int.class).invoke(dmg, 0);
            return snapshotFromDisplayInfo(info);
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static DisplaySnapshot snapshotFromDisplayInfo(Object info) throws Exception {
        if (info == null) return null;
        Class<?> cls = info.getClass();
        int width = cls.getField("logicalWidth").getInt(info);
        int height = cls.getField("logicalHeight").getInt(info);
        int rotation = cls.getField("rotation").getInt(info);
        int layerStack = cls.getField("layerStack").getInt(info);
        int density = DEFAULT_DENSITY_DPI;
        try {
            density = cls.getField("logicalDensityDpi").getInt(info);
        } catch (NoSuchFieldException ignored) {
        }
        if (width <= 0 || height <= 0) return null;
        return new DisplaySnapshot(width, height, rotation, layerStack, density);
    }

    private static DisplaySnapshot queryDisplayFromSurfaceControl() {
        try {
            Class<?> sc = Class.forName("android.view.SurfaceControl");
            Object dynamicInfo = null;
            Method getDynamicById = findMethod(sc, "getDynamicDisplayInfo", long.class);
            if (getDynamicById != null) {
                Long displayId = getPrimaryDisplayId(sc);
                if (displayId != null) {
                    dynamicInfo = getDynamicById.invoke(null, displayId);
                }
            }
            if (dynamicInfo == null) {
                Method getDynamicByToken = findMethod(sc, "getDynamicDisplayInfo", IBinder.class);
                if (getDynamicByToken != null) {
                    IBinder token = getPrimaryDisplayToken(sc);
                    if (token != null) {
                        dynamicInfo = getDynamicByToken.invoke(null, token);
                    }
                }
            }
            if (dynamicInfo == null) return null;
            int activeId = dynamicInfo.getClass().getField("activeDisplayModeId")
                    .getInt(dynamicInfo);
            Object[] modes = (Object[]) dynamicInfo.getClass().getField("supportedDisplayModes")
                    .get(dynamicInfo);
            if (modes == null || modes.length == 0) return null;
            Object selected = modes[0];
            for (Object mode : modes) {
                if (mode != null && mode.getClass().getField("id").getInt(mode) == activeId) {
                    selected = mode;
                    break;
                }
            }
            if (selected == null) return null;
            Field wField = selected.getClass().getField("width");
            Field hField = selected.getClass().getField("height");
            int width = wField.getInt(selected);
            int height = hField.getInt(selected);
            int rotation = queryWindowRotation();
            if ((rotation & 1) != 0) {
                int tmp = width;
                width = height;
                height = tmp;
            }
            if (width <= 0 || height <= 0) return null;
            return new DisplaySnapshot(width, height, rotation, 0, DEFAULT_DENSITY_DPI);
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static int queryWindowRotation() {
        try {
            Class<?> serviceManager = Class.forName("android.os.ServiceManager");
            IBinder binder = (IBinder) serviceManager.getMethod("getService", String.class)
                    .invoke(null, "window");
            if (binder == null) return 0;
            Class<?> stub = Class.forName("android.view.IWindowManager$Stub");
            Object wm = stub.getMethod("asInterface", IBinder.class).invoke(null, binder);
            if (wm == null) return 0;
            return (Integer) wm.getClass().getMethod("getDefaultDisplayRotation").invoke(wm);
        } catch (Throwable ignored) {
            return 0;
        }
    }

    private DisplayBridge() { }
}
