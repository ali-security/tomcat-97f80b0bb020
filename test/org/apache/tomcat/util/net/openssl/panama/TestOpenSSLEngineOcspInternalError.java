/*
 *  Licensed to the Apache Software Foundation (ASF) under one or more
 *  contributor license agreements.  See the NOTICE file distributed with
 *  this work for additional information regarding copyright ownership.
 *  The ASF licenses this file to You under the Apache License, Version 2.0
 *  (the "License"); you may not use this file except in compliance with
 *  the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */
package org.apache.tomcat.util.net.openssl.panama;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.invoke.MethodHandle;
import java.lang.reflect.Array;
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.AfterClass;
import org.junit.Assert;
import org.junit.Assume;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Test;

import org.apache.catalina.core.OpenSSLLifecycleListener;
import org.apache.tomcat.util.compat.JreCompat;

/**
 * Tests the OCSP handling of the FFM based OpenSSLEngine (CVE-2026-34500). The full verify callback of the engine is
 * driven by a real X509_verify_cert() call for a certificate whose AIA extension points at a local OCSP responder.
 * <p>
 * Only network errors, HTTP errors and the tryLater / internalError OCSP response statuses may soft-fail. Any other
 * failure to obtain a valid, authenticated response (malformed or unauthenticated responses, other error statuses,
 * oversized responses) must fail certificate verification.
 * <p>
 * The test sources are compiled for Java 8 so the FFM API and the FFM based classes are only accessed via reflection.
 */
public class TestOpenSSLEngineOcspInternalError {

    // Values from openssl/x509_vfy.h
    private static final int X509_V_ERR_APPLICATION_VERIFICATION = 50;
    private static final int X509_V_ERR_OCSP_RESP_INVALID = 96;
    private static final long X509_V_FLAG_PARTIAL_CHAIN = 0x80000L;

    // Values from openssl/ocsp.h
    private static final int OCSP_RESPONSE_STATUS_MALFORMEDREQUEST = 1;
    private static final int OCSP_RESPONSE_STATUS_INTERNALERROR = 2;
    private static final int OCSP_RESPONSE_STATUS_TRYLATER = 3;
    private static final int OCSP_RESPONSE_STATUS_SIGREQUIRED = 5;
    private static final int OCSP_RESPONSE_STATUS_UNAUTHORIZED = 6;

    private static final int OCSP_TIMEOUT = 1000;

    private static Responder responder;
    private static File certDir;
    private static byte[] caDer;
    private static byte[] leafDer;
    private static byte[] leafNoAiaDer;
    private static byte[] leafDeadPortDer;

    private static Class<?> opensslClass;
    private static Class<?> opensslMacrosClass;
    private static Class<?> memorySegmentClass;
    private static Class<?> arenaClass;
    private static Object nullSegment;
    private static Object addressLayout;
    private static Object intLayout;
    private static Object byteLayout;
    private static Method allocateBytes;
    private static Method allocateAddress;
    private static Constructor<?> engineStateConstructor;
    private static Field certificateVerifyModeField;
    private static Constructor<?> verifyCallbackConstructor;
    private static Method allocateVerifyCallback;
    private static MethodHandle x509StoreNew;
    private static MethodHandle x509StoreAddCert;
    private static MethodHandle x509StoreFree;
    private static MethodHandle x509StoreCtxNew;
    private static MethodHandle x509StoreCtxInit;
    private static MethodHandle x509StoreCtxFree;
    private static MethodHandle x509StoreCtxSetExData;
    private static MethodHandle x509StoreCtxSetVerifyCb;
    private static MethodHandle x509VerifyCert;


    @BeforeClass
    public static void setUp() throws Throwable {
        Assume.assumeTrue("The FFM API requires Java 22 or later", JreCompat.isJre22Available());
        new OpenSSLLifecycleListener();
        Assume.assumeTrue("OpenSSL is not available", OpenSSLLifecycleListener.isAvailable());
        Class<?> compatibilityClass = Class.forName("org.apache.tomcat.util.openssl.openssl_h_Compatibility");
        Assume.assumeFalse("BoringSSL does not support OCSP checks",
                compatibilityClass.getField("BORINGSSL").getBoolean(null));
        Assume.assumeFalse("LibreSSL is not tested", compatibilityClass.getField("LIBRESSL").getBoolean(null));

        initReflection();

        responder = new Responder();
        Thread responderThread = new Thread(responder, "OCSP-Responder");
        responderThread.setDaemon(true);
        responderThread.start();

        int deadPort;
        try (ServerSocket serverSocket = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            deadPort = serverSocket.getLocalPort();
        }

        certDir = Files.createTempDirectory("tomcat-ocsp-").toFile();
        generateCertificates(responder.getPort(), deadPort);
    }


    @AfterClass
    public static void tearDown() {
        if (responder != null) {
            responder.stop();
            responder = null;
        }
        if (certDir != null) {
            File[] files = certDir.listFiles();
            if (files != null) {
                for (File file : files) {
                    Assert.assertTrue(file.delete());
                }
            }
            Assert.assertTrue(certDir.delete());
            certDir = null;
        }
    }


    @Before
    public void resetResponder() {
        responder.requestCount.set(0);
    }


    @Test
    public void testTryLaterSoftFails() throws Throwable {
        responder.setOcspStatus(OCSP_RESPONSE_STATUS_TRYLATER);
        doTestSoftFail(leafDer, true);
    }


    @Test
    public void testInternalErrorSoftFails() throws Throwable {
        responder.setOcspStatus(OCSP_RESPONSE_STATUS_INTERNALERROR);
        doTestSoftFail(leafDer, true);
    }


    @Test
    public void testHttpErrorSoftFails() throws Throwable {
        responder.setMode(Mode.HTTP_ERROR);
        doTestSoftFail(leafDer, true);
    }


    @Test
    public void testReadTimeoutSoftFails() throws Throwable {
        responder.setMode(Mode.NO_RESPONSE);
        doTestSoftFail(leafDer, true);
    }


    @Test
    public void testConnectionRefusedSoftFails() throws Throwable {
        responder.setMode(Mode.GARBAGE);
        doTestSoftFail(leafDeadPortDer, false);
    }


    @Test
    public void testNoOcspUrlSoftFails() throws Throwable {
        responder.setMode(Mode.GARBAGE);
        doTestSoftFail(leafNoAiaDer, false);
    }


    @Test
    public void testUnauthorizedHardFails() throws Throwable {
        responder.setOcspStatus(OCSP_RESPONSE_STATUS_UNAUTHORIZED);
        doTestHardFail(X509_V_ERR_APPLICATION_VERIFICATION);
    }


    @Test
    public void testMalformedRequestHardFails() throws Throwable {
        responder.setOcspStatus(OCSP_RESPONSE_STATUS_MALFORMEDREQUEST);
        doTestHardFail(X509_V_ERR_APPLICATION_VERIFICATION);
    }


    @Test
    public void testSigRequiredHardFails() throws Throwable {
        responder.setOcspStatus(OCSP_RESPONSE_STATUS_SIGREQUIRED);
        doTestHardFail(X509_V_ERR_APPLICATION_VERIFICATION);
    }


    @Test
    public void testInvalidResponseHardFails() throws Throwable {
        responder.setMode(Mode.GARBAGE);
        doTestHardFail(X509_V_ERR_APPLICATION_VERIFICATION);
    }


    @Test
    public void testOversizedResponseHardFails() throws Throwable {
        responder.setMode(Mode.OVERSIZED);
        doTestHardFail(X509_V_ERR_OCSP_RESP_INVALID);
    }


    @Test
    public void testTrustAnchorNotChecked() throws Throwable {
        // The leaf certificate itself is the trust anchor so its revocation status must not be checked
        responder.setMode(Mode.GARBAGE);
        int[] result = verify(leafDer, true);
        Assert.assertEquals("Verification of a trust anchor failed with error [" + result[1] + "]", 1, result[0]);
        Assert.assertEquals("The revocation status of a trust anchor was checked", 0, responder.requestCount.get());
    }


    private void doTestSoftFail(byte[] certificate, boolean expectRequest) throws Throwable {
        int[] result = verify(certificate, false);
        Assert.assertEquals("Verification failed with error [" + result[1] + "] rather than soft-failing", 1,
                result[0]);
        if (expectRequest) {
            Assert.assertTrue("No OCSP request was received", responder.requestCount.get() > 0);
        } else {
            Assert.assertEquals(0, responder.requestCount.get());
        }
    }


    private void doTestHardFail(int expectedError) throws Throwable {
        int[] result = verify(leafDer, false);
        Assert.assertTrue("Verification succeeded with error [" + result[1] + "] - the OCSP check soft-failed",
                result[0] <= 0);
        Assert.assertEquals(expectedError, result[1]);
        Assert.assertTrue("No OCSP request was received", responder.requestCount.get() > 0);
    }


    /*
     * Verifies the given certificate with the verify callback of OpenSSLEngine (OCSP checks enabled, client
     * certificate required). Returns the result of X509_verify_cert() and the final X509_STORE_CTX error.
     */
    private static int[] verify(byte[] certificate, boolean trustLeafOnly) throws Throwable {
        Object arena = arenaClass.getMethod("ofConfined").invoke(null);
        try {
            Object ca = d2iX509(arena, caDer);
            Object leaf = d2iX509(arena, certificate);
            Object store = x509StoreNew.invokeWithArguments();
            Object sslCtx = ossl("SSL_CTX_new", ossl("TLS_server_method"));
            Object ssl = ossl("SSL_new", sslCtx);
            Runnable engineState = (Runnable) engineStateConstructor.newInstance(ssl, nullSegment,
                    Integer.valueOf(10), Boolean.FALSE, Integer.valueOf(OCSP_TIMEOUT), Integer.valueOf(0));
            Object x509ctx = x509StoreCtxNew.invokeWithArguments();
            try {
                certificateVerifyModeField.setInt(engineState,
                        ((Integer) ossl("SSL_VERIFY_FAIL_IF_NO_PEER_CERT")).intValue());
                if (trustLeafOnly) {
                    Assert.assertEquals(1, intValue(x509StoreAddCert.invokeWithArguments(store, leaf)));
                    ossl("X509_STORE_set_flags", store, Long.valueOf(X509_V_FLAG_PARTIAL_CHAIN));
                } else {
                    Assert.assertEquals(1, intValue(x509StoreAddCert.invokeWithArguments(store, ca)));
                }
                Assert.assertEquals(1, intValue(x509StoreCtxInit.invokeWithArguments(x509ctx, store, leaf,
                        nullSegment)));
                Object exDataIndex = ossl("SSL_get_ex_data_X509_STORE_CTX_idx");
                Assert.assertEquals(1, intValue(x509StoreCtxSetExData.invokeWithArguments(x509ctx, exDataIndex,
                        ssl)));
                Object callback = allocateVerifyCallback.invoke(null, verifyCallbackConstructor.newInstance(), arena);
                x509StoreCtxSetVerifyCb.invokeWithArguments(x509ctx, callback);

                int result = intValue(x509VerifyCert.invokeWithArguments(x509ctx));
                int error = intValue(ossl("X509_STORE_CTX_get_error", x509ctx));
                return new int[] { result, error };
            } finally {
                x509StoreCtxFree.invokeWithArguments(x509ctx);
                // Frees the SSL
                engineState.run();
                ossl("SSL_CTX_free", sslCtx);
                x509StoreFree.invokeWithArguments(store);
                ossl("X509_free", leaf);
                ossl("X509_free", ca);
            }
        } finally {
            arenaClass.getMethod("close").invoke(arena);
        }
    }


    private static int intValue(Object value) {
        return ((Integer) value).intValue();
    }


    private static Object d2iX509(Object arena, byte[] der) throws Exception {
        Object data = allocateBytes.invoke(arena, byteLayout, der);
        Object pointer = allocateAddress.invoke(arena, addressLayout, data);
        Object x509 = ossl("d2i_X509", nullSegment, pointer, Long.valueOf(der.length));
        Assert.assertNotEquals("Failed to parse certificate", 0L,
                ((Long) memorySegmentClass.getMethod("address").invoke(x509)).longValue());
        return x509;
    }


    /*
     * Calls a function or constant accessor of the generated OpenSSL bindings.
     */
    private static Object ossl(String name, Object... args) throws Exception {
        for (Class<?> clazz : new Class<?>[] { opensslClass, opensslMacrosClass }) {
            for (Method method : clazz.getMethods()) {
                if (method.getName().equals(name) && method.getParameterCount() == args.length) {
                    Class<?>[] types = method.getParameterTypes();
                    Object[] converted = args.clone();
                    for (int i = 0; i < args.length; i++) {
                        if (types[i] == long.class && args[i] instanceof Integer) {
                            converted[i] = Long.valueOf(((Integer) args[i]).longValue());
                        }
                    }
                    return method.invoke(null, converted);
                }
            }
        }
        throw new NoSuchMethodException(name);
    }


    private static void initReflection() throws Exception {
        opensslClass = Class.forName("org.apache.tomcat.util.openssl.openssl_h");
        opensslMacrosClass = Class.forName("org.apache.tomcat.util.openssl.openssl_h_Macros");
        memorySegmentClass = Class.forName("java.lang.foreign.MemorySegment");
        arenaClass = Class.forName("java.lang.foreign.Arena");
        Class<?> valueLayoutClass = Class.forName("java.lang.foreign.ValueLayout");
        nullSegment = memorySegmentClass.getField("NULL").get(null);
        addressLayout = valueLayoutClass.getField("ADDRESS").get(null);
        intLayout = valueLayoutClass.getField("JAVA_INT").get(null);
        byteLayout = valueLayoutClass.getField("JAVA_BYTE").get(null);
        allocateBytes = arenaClass.getMethod("allocateFrom", Class.forName("java.lang.foreign.ValueLayout$OfByte"),
                byte[].class);
        allocateAddress = arenaClass.getMethod("allocateFrom", Class.forName("java.lang.foreign.AddressLayout"),
                memorySegmentClass);

        String engineClassName = "org.apache.tomcat.util.net.openssl.panama.OpenSSLEngine";
        // Initialise the engine before it is used from the verify callback
        Class.forName(engineClassName);
        Class<?> engineStateClass = Class.forName(engineClassName + "$EngineState");
        engineStateConstructor = engineStateClass.getDeclaredConstructor(memorySegmentClass, memorySegmentClass,
                int.class, boolean.class, int.class, int.class);
        engineStateConstructor.setAccessible(true);
        certificateVerifyModeField = engineStateClass.getDeclaredField("certificateVerifyMode");
        certificateVerifyModeField.setAccessible(true);
        Class<?> verifyCallbackClass = Class.forName(engineClassName + "$VerifyCallback");
        verifyCallbackConstructor = verifyCallbackClass.getDeclaredConstructor();
        verifyCallbackConstructor.setAccessible(true);
        Class<?> callbackClass = Class.forName("org.apache.tomcat.util.openssl.SSL_CTX_set_verify$callback");
        Class<?> functionClass = Class.forName("org.apache.tomcat.util.openssl.SSL_CTX_set_verify$callback$Function");
        allocateVerifyCallback = callbackClass.getMethod("allocate", functionClass, arenaClass);

        // Functions without generated bindings
        x509StoreNew = downcall("X509_STORE_new", addressLayout);
        x509StoreAddCert = downcall("X509_STORE_add_cert", intLayout, addressLayout, addressLayout);
        x509StoreFree = downcall("X509_STORE_free", null, addressLayout);
        x509StoreCtxNew = downcall("X509_STORE_CTX_new", addressLayout);
        x509StoreCtxInit = downcall("X509_STORE_CTX_init", intLayout, addressLayout, addressLayout, addressLayout,
                addressLayout);
        x509StoreCtxFree = downcall("X509_STORE_CTX_free", null, addressLayout);
        x509StoreCtxSetExData = downcall("X509_STORE_CTX_set_ex_data", intLayout, addressLayout, intLayout,
                addressLayout);
        x509StoreCtxSetVerifyCb = downcall("X509_STORE_CTX_set_verify_cb", null, addressLayout, addressLayout);
        x509VerifyCert = downcall("X509_verify_cert", intLayout, addressLayout);
    }


    private static MethodHandle downcall(String name, Object resultLayout, Object... argLayouts) throws Exception {
        Method findOrThrow = opensslClass.getDeclaredMethod("findOrThrow", String.class);
        findOrThrow.setAccessible(true);
        Object address = findOrThrow.invoke(null, name);
        Class<?> memoryLayoutClass = Class.forName("java.lang.foreign.MemoryLayout");
        Class<?> descriptorClass = Class.forName("java.lang.foreign.FunctionDescriptor");
        Object layouts = Array.newInstance(memoryLayoutClass, argLayouts.length);
        for (int i = 0; i < argLayouts.length; i++) {
            Array.set(layouts, i, argLayouts[i]);
        }
        Object descriptor;
        if (resultLayout == null) {
            descriptor = descriptorClass.getMethod("ofVoid", layouts.getClass()).invoke(null, layouts);
        } else {
            descriptor = descriptorClass.getMethod("of", memoryLayoutClass, layouts.getClass()).invoke(null,
                    resultLayout, layouts);
        }
        Class<?> linkerClass = Class.forName("java.lang.foreign.Linker");
        Object linker = linkerClass.getMethod("nativeLinker").invoke(null);
        Object options = Array.newInstance(Class.forName("java.lang.foreign.Linker$Option"), 0);
        return (MethodHandle) linkerClass.getMethod("downcallHandle", memorySegmentClass, descriptorClass,
                options.getClass()).invoke(linker, address, descriptor, options);
    }


    private static void generateCertificates(int port, int deadPort) throws Exception {
        String keystore = new File(certDir, "ocsp.p12").getAbsolutePath();
        String csr = new File(certDir, "leaf.csr").getAbsolutePath();
        String ca = new File(certDir, "ca.pem").getAbsolutePath();
        String leaf = new File(certDir, "leaf.pem").getAbsolutePath();
        String leafNoAia = new File(certDir, "leaf-no-aia.pem").getAbsolutePath();
        String leafDeadPort = new File(certDir, "leaf-dead-port.pem").getAbsolutePath();

        keytool(keystore, "-genkeypair", "-alias", "ca", "-keyalg", "RSA", "-keysize", "2048", "-validity", "30",
                "-dname", "CN=Tomcat OCSP Test CA", "-ext", "bc:c");
        keytool(keystore, "-genkeypair", "-alias", "leaf", "-keyalg", "RSA", "-keysize", "2048", "-validity", "30",
                "-dname", "CN=Tomcat OCSP Test Leaf");
        keytool(keystore, "-certreq", "-alias", "leaf", "-file", csr);
        keytool(keystore, "-exportcert", "-rfc", "-alias", "ca", "-file", ca);
        keytool(keystore, "-gencert", "-rfc", "-alias", "ca", "-infile", csr, "-outfile", leaf, "-validity", "30",
                "-ext", "aia=ocsp:uri:http://127.0.0.1:" + port + "/ocsp");
        keytool(keystore, "-gencert", "-rfc", "-alias", "ca", "-infile", csr, "-outfile", leafDeadPort, "-validity",
                "30", "-ext", "aia=ocsp:uri:http://127.0.0.1:" + deadPort + "/ocsp");
        keytool(keystore, "-gencert", "-rfc", "-alias", "ca", "-infile", csr, "-outfile", leafNoAia, "-validity",
                "30");

        caDer = readCertificate(ca, false);
        leafDer = readCertificate(leaf, true);
        leafDeadPortDer = readCertificate(leafDeadPort, true);
        leafNoAiaDer = readCertificate(leafNoAia, false);
    }


    private static byte[] readCertificate(String file, boolean expectAia) throws Exception {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        try (InputStream is = new FileInputStream(file)) {
            X509Certificate certificate = (X509Certificate) cf.generateCertificate(is);
            // id-pe-authorityInfoAccess
            Assert.assertEquals(Boolean.valueOf(expectAia),
                    Boolean.valueOf(certificate.getExtensionValue("1.3.6.1.5.5.7.1.1") != null));
            return certificate.getEncoded();
        }
    }


    private static void keytool(String keystore, String... args) throws Exception {
        List<String> command = new ArrayList<>();
        command.add(System.getProperty("java.home") + File.separator + "bin" + File.separator + "keytool");
        command.addAll(Arrays.asList(args));
        command.addAll(Arrays.asList("-keystore", keystore, "-storetype", "PKCS12", "-storepass", "changeit",
                "-noprompt"));
        ProcessBuilder processBuilder = new ProcessBuilder(command);
        processBuilder.directory(certDir);
        processBuilder.redirectErrorStream(true);
        Process process = processBuilder.start();
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        try (InputStream is = process.getInputStream()) {
            byte[] buf = new byte[1024];
            int read;
            while ((read = is.read(buf)) > 0) {
                output.write(buf, 0, read);
            }
        }
        Assert.assertEquals("keytool " + command + " failed: " + output.toString("ISO-8859-1"), 0,
                process.waitFor());
    }


    private enum Mode {
        STATUS,
        HTTP_ERROR,
        GARBAGE,
        OVERSIZED,
        NO_RESPONSE
    }


    /*
     * Minimal HTTP based OCSP responder that returns a fixed, configurable response.
     */
    private static final class Responder implements Runnable {

        private final ServerSocket serverSocket;
        private final AtomicInteger requestCount = new AtomicInteger();
        private volatile Mode mode = Mode.GARBAGE;
        private volatile int ocspStatus;
        private volatile boolean running = true;

        Responder() throws IOException {
            serverSocket = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"));
        }

        int getPort() {
            return serverSocket.getLocalPort();
        }

        void setMode(Mode mode) {
            this.mode = mode;
        }

        void setOcspStatus(int ocspStatus) {
            this.ocspStatus = ocspStatus;
            this.mode = Mode.STATUS;
        }

        void stop() {
            running = false;
            try {
                serverSocket.close();
            } catch (IOException ioe) {
                // Ignore
            }
        }

        @Override
        public void run() {
            while (running) {
                final Socket socket;
                try {
                    socket = serverSocket.accept();
                } catch (IOException ioe) {
                    return;
                }
                Thread handler = new Thread(() -> handle(socket), "OCSP-Responder-Handler");
                handler.setDaemon(true);
                handler.start();
            }
        }

        private void handle(Socket socket) {
            try (Socket s = socket; InputStream is = s.getInputStream(); OutputStream os = s.getOutputStream()) {
                int contentLength = readHeaders(is);
                for (int i = 0; i < contentLength; i++) {
                    if (is.read() < 0) {
                        break;
                    }
                }
                requestCount.incrementAndGet();
                switch (mode) {
                    case STATUS:
                        // OCSPResponse ::= SEQUENCE { responseStatus ENUMERATED } with no responseBytes
                        writeResponse(os, "200 OK", new byte[] { 0x30, 0x03, 0x0A, 0x01, (byte) ocspStatus });
                        break;
                    case HTTP_ERROR:
                        writeResponse(os, "500 Internal Server Error", new byte[0]);
                        break;
                    case GARBAGE:
                        writeResponse(os, "200 OK",
                                "This is not an OCSP response".getBytes(StandardCharsets.ISO_8859_1));
                        break;
                    case OVERSIZED: {
                        byte[] body = new byte[70 * 1024];
                        Arrays.fill(body, (byte) 0x30);
                        writeResponse(os, "200 OK", body);
                        break;
                    }
                    case NO_RESPONSE:
                        // Never respond. Wait for the client to time out and close the connection.
                        while (is.read() >= 0) {
                            // Ignore
                        }
                        break;
                }
            } catch (IOException ioe) {
                // Ignore - the client may close the connection before the response is complete
            }
        }

        private static int readHeaders(InputStream is) throws IOException {
            ByteArrayOutputStream headers = new ByteArrayOutputStream();
            int matched = 0;
            int b;
            while (matched < 4 && (b = is.read()) >= 0) {
                headers.write(b);
                if ((b == '\r' && (matched == 0 || matched == 2)) || (b == '\n' && (matched == 1 || matched == 3))) {
                    matched++;
                } else {
                    matched = (b == '\r') ? 1 : 0;
                }
            }
            int contentLength = 0;
            for (String line : headers.toString("ISO-8859-1").split("\r\n")) {
                int colon = line.indexOf(':');
                if (colon > 0 &&
                        "content-length".equals(line.substring(0, colon).trim().toLowerCase(Locale.ENGLISH))) {
                    contentLength = Integer.parseInt(line.substring(colon + 1).trim());
                }
            }
            return contentLength;
        }

        private static void writeResponse(OutputStream os, String status, byte[] body) throws IOException {
            String head = "HTTP/1.1 " + status + "\r\n" + "Content-Type: application/ocsp-response\r\n" +
                    "Content-Length: " + body.length + "\r\n" + "Connection: close\r\n\r\n";
            os.write(head.getBytes(StandardCharsets.ISO_8859_1));
            os.write(body);
            os.flush();
        }
    }
}
