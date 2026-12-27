/*
 * Copyright (C) 2026, Tencent. All rights reserved.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 * This code is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License version 2 only, as
 * published by the Free Software Foundation.
 *
 * This code is distributed in the hope that it will be useful, but WITHOUT
 * ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
 * FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General Public License
 * version 2 for more details (a copy is included in the LICENSE file that
 * accompanied this code).
 *
 * You should have received a copy of the GNU General Public License version
 * 2 along with this work; if not, write to the Free Software Foundation,
 * Inc., 51 Franklin St, Fifth Floor, Boston, MA 02110-1301 USA.
 */

package com.tencent.kona.ssl.tlcp;

import com.tencent.kona.ssl.TestUtils;
import com.tencent.kona.ssl.interop.ContextProtocol;
import com.tencent.kona.ssl.interop.Provider;
import com.tencent.kona.ssl.interop.SmCertTuple;
import com.tencent.kona.ssl.interop.Utilities;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLEngineResult;
import javax.net.ssl.SSLException;
import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;

/**
 * Regression coverage for TLCP handshake message validation (TKSS-1322):
 * <ul>
 *   <li>Certificate.certificate_list length shorter than the encoded
 *       certificates must be rejected instead of silently completing the
 *       handshake with a negative remaining length;</li>
 *   <li>CertificateVerify trailing bytes after the signature vector must be
 *       rejected;</li>
 *   <li>ClientHello with an empty compression_methods vector must be
 *       rejected.</li>
 * </ul>
 *
 * <p>Two Kona TLCP engines run in memory with a handshake message rewriter
 * between them that tampers the client-&gt;server flight.
 */
public class TlcpHandshakeValidationTest {

    private static final String ECDHE = "TLCP_ECDHE_SM4_CBC_SM3";

    private enum Tamper {
        NONE,
        CERT_LIST_SHORT,      // certificate_list length is 1 byte too small
        CERTVERIFY_TRAILING,  // two extra bytes after the signature
        EMPTY_COMPRESSION     // compression_methods length set to 0
    }

    @BeforeAll
    public static void setup() {
        TestUtils.addProviders();
    }

    @Test
    public void normalHandshakeSucceeds() throws Exception {
        Result r = handshake(Tamper.NONE);
        Assertions.assertTrue(r.clientFinished && r.serverFinished,
                "untampered handshake must complete: " + r);
    }

    @Test
    public void shortCertificateListLengthRejected() throws Exception {
        Result r = handshake(Tamper.CERT_LIST_SHORT);
        Assertions.assertEquals(1, r.certTampered);
        Assertions.assertFalse(r.clientFinished && r.serverFinished,
                "short certificate_list length must be rejected: " + r);
        assertServerFailure(r, "(decode_error) Error parsing certificate message: "
                + "certificate_list length overflow");
    }

    @Test
    public void certificateVerifyTrailingDataRejected() throws Exception {
        Result r = handshake(Tamper.CERTVERIFY_TRAILING);
        Assertions.assertEquals(1, r.certVerifyTampered);
        Assertions.assertFalse(r.clientFinished && r.serverFinished,
                "CertificateVerify trailing data must be rejected: " + r);
        assertServerFailure(r,
                "(decode_error) Invalid CertificateVerify message: trailing data");
    }

    @Test
    public void emptyCompressionMethodsRejected() throws Exception {
        Result r = handshake(Tamper.EMPTY_COMPRESSION);
        Assertions.assertEquals(1, r.compressionTampered);
        Assertions.assertFalse(r.clientFinished && r.serverFinished,
                "empty compression_methods must be rejected: " + r);
        assertServerFailure(r, "(illegal_parameter) Invalid ClientHello message: "
                + "no compression method");
    }

    private static void assertServerFailure(Result result, String expectedMessage) {
        Assertions.assertTrue(result.serverFailure instanceof SSLException,
                "expected a server-side SSLException: " + result);
        Assertions.assertEquals(expectedMessage, result.serverFailure.getMessage());
    }

    private static final class Result {
        boolean clientFinished;
        boolean serverFinished;
        boolean serverRejected;
        Throwable serverFailure;
        int certTampered;
        int certVerifyTampered;
        int compressionTampered;

        @Override
        public String toString() {
            return "(clientFinished=" + clientFinished
                    + ", serverFinished=" + serverFinished
                    + ", serverRejected=" + serverRejected
                    + ", serverFailure=" + serverFailure + ")";
        }
    }

    private Result handshake(Tamper tamper) throws Exception {
        SSLContext serverCtx = Utilities.createSSLContext(
                Provider.KONA, ContextProtocol.TLCP11,
                new SmCertTuple(TlcpUtils.CA_CERT,
                        TlcpUtils.SERVER_SIGN_CERT, TlcpUtils.SERVER_ENC_CERT,
                        TlcpUtils.INTCA_CERT));
        SSLContext clientCtx = Utilities.createSSLContext(
                Provider.KONA, ContextProtocol.TLCP11,
                new SmCertTuple(TlcpUtils.CA_CERT,
                        TlcpUtils.CLIENT_SIGN_CERT, TlcpUtils.CLIENT_ENC_CERT,
                        TlcpUtils.INTCA_CERT));

        SSLEngine serverEngine = serverCtx.createSSLEngine();
        serverEngine.setUseClientMode(false);
        serverEngine.setNeedClientAuth(true);
        serverEngine.setEnabledProtocols(new String[]{"TLCPv1.1"});

        SSLEngine clientEngine = clientCtx.createSSLEngine();
        clientEngine.setUseClientMode(true);
        clientEngine.setEnabledProtocols(new String[]{"TLCPv1.1"});
        clientEngine.setEnabledCipherSuites(new String[]{ECDHE});

        int netMax = clientEngine.getSession().getPacketBufferSize();
        int appMax = clientEngine.getSession().getApplicationBufferSize();
        ByteBuffer wrapOut = ByteBuffer.allocate(netMax + 64);
        ByteBuffer appIn = ByteBuffer.allocate(appMax + 64);
        ByteBuffer empty = ByteBuffer.allocate(0);

        Rewriter rewriter = new Rewriter(tamper);
        Result result = new Result();

        clientEngine.beginHandshake();
        serverEngine.beginHandshake();

        ByteArrayOutputStream toClient = new ByteArrayOutputStream();
        ByteArrayOutputStream toServer = new ByteArrayOutputStream();

        handshakeLoop:
        for (int guard = 0; guard < 200; guard++) {
            boolean acted = false;

            while (serverEngine.getHandshakeStatus()
                    == SSLEngineResult.HandshakeStatus.NEED_WRAP) {
                wrapOut.clear();
                SSLEngineResult res;
                try {
                    res = serverEngine.wrap(empty, wrapOut);
                } catch (Throwable e) {
                    result.serverRejected = true;
                    result.serverFailure = e;
                    break handshakeLoop;
                }
                wrapOut.flip();
                if (wrapOut.hasRemaining()) {
                    toClient.write(wrapOut.array(), wrapOut.arrayOffset()
                            + wrapOut.position(), wrapOut.remaining());
                }
                Throwable failure = runTasksCatching(serverEngine);
                if (failure != null) {
                    result.serverRejected = true;
                    result.serverFailure = failure;
                    break handshakeLoop;
                }
                acted = true;
                if (res.getHandshakeStatus()
                        == SSLEngineResult.HandshakeStatus.FINISHED) {
                    result.serverFinished = true;
                }
            }

            if (toClient.size() > 0) {
                ByteBuffer in = ByteBuffer.wrap(toClient.toByteArray());
                try {
                    while (in.hasRemaining()) {
                        appIn.clear();
                        SSLEngineResult res = clientEngine.unwrap(in, appIn);
                        runTasks(clientEngine);
                        acted = true;
                        if (res.getHandshakeStatus()
                                == SSLEngineResult.HandshakeStatus.FINISHED) {
                            result.clientFinished = true;
                        }
                        if (res.getStatus() == SSLEngineResult.Status.BUFFER_UNDERFLOW
                                || res.getStatus() == SSLEngineResult.Status.CLOSED
                                || res.bytesConsumed() == 0) {
                            break;
                        }
                    }
                } catch (SSLException e) {
                    // peer rejected; keep draining the server side below
                }
                byte[] rem = new byte[in.remaining()];
                in.get(rem);
                toClient.reset();
                toClient.write(rem, 0, rem.length);
            }

            while (clientEngine.getHandshakeStatus()
                    == SSLEngineResult.HandshakeStatus.NEED_WRAP) {
                wrapOut.clear();
                SSLEngineResult res = clientEngine.wrap(empty, wrapOut);
                wrapOut.flip();
                if (wrapOut.hasRemaining()) {
                    byte[] raw = new byte[wrapOut.remaining()];
                    wrapOut.get(raw);
                    toServer.write(rewriter.feed(raw, raw.length), 0,
                            rewriter.lastLength);
                }
                Throwable clientFailure = runTasksCatching(clientEngine);
                if (clientFailure != null) {
                    // peer rejected; the server side sees the abort below
                }
                acted = true;
                if (res.getHandshakeStatus()
                        == SSLEngineResult.HandshakeStatus.FINISHED) {
                    result.clientFinished = true;
                }
            }

            if (toServer.size() > 0) {
                ByteBuffer in = ByteBuffer.wrap(toServer.toByteArray());
                try {
                    unwrapLoop:
                    while (in.hasRemaining()) {
                        appIn.clear();
                        SSLEngineResult res = serverEngine.unwrap(in, appIn);
                        Throwable serverFailure = runTasksCatching(serverEngine);
                        if (serverFailure != null) {
                            result.serverRejected = true;
                            result.serverFailure = serverFailure;
                            break unwrapLoop;
                        }
                        acted = true;
                        if (res.getHandshakeStatus()
                                == SSLEngineResult.HandshakeStatus.FINISHED) {
                            result.serverFinished = true;
                        }
                        if (res.getStatus() == SSLEngineResult.Status.BUFFER_UNDERFLOW
                                || res.getStatus() == SSLEngineResult.Status.CLOSED
                                || res.bytesConsumed() == 0) {
                            break;
                        }
                    }
                } catch (SSLException e) {
                    result.serverRejected = true;
                    result.serverFailure = e;
                    break;
                }
                byte[] rem = new byte[in.remaining()];
                in.get(rem);
                toServer.reset();
                toServer.write(rem, 0, rem.length);
            }

            if (((result.clientFinished && result.serverFinished)
                    || result.serverRejected) && guard > 1) {
                break;
            }
            if (!acted) {
                break;
            }
        }

        result.certTampered = rewriter.certTampered;
        result.certVerifyTampered = rewriter.certVerifyTampered;
        result.compressionTampered = rewriter.compressionTampered;
        return result;
    }

    private static void runTasks(SSLEngine engine) {
        if (engine.getHandshakeStatus()
                == SSLEngineResult.HandshakeStatus.NEED_TASK) {
            Runnable task;
            while ((task = engine.getDelegatedTask()) != null) {
                task.run();
            }
        }
    }

    private static Throwable runTasksCatching(SSLEngine engine) {
        try {
            runTasks(engine);
            return null;
        } catch (Throwable e) {
            return e.getCause() != null ? e.getCause() : e;
        }
    }

    // Rewrites client->server plaintext handshake messages.
    private static final class Rewriter {
        final Tamper tamper;
        private final ByteArrayOutputStream recordBuf = new ByteArrayOutputStream();
        private final ByteArrayOutputStream hsBuf = new ByteArrayOutputStream();
        private boolean raw = false;
        private int verHi = 0x01;
        private int verLo = 0x01;
        int lastLength;
        int certTampered;
        int certVerifyTampered;
        int compressionTampered;

        Rewriter(Tamper tamper) {
            this.tamper = tamper;
        }

        byte[] feed(byte[] data, int len) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            if (raw) {
                out.write(data, 0, len);
                lastLength = out.size();
                return out.toByteArray();
            }
            recordBuf.write(data, 0, len);
            while (!raw) {
                byte[] all = recordBuf.toByteArray();
                if (all.length < 5) {
                    break;
                }
                int type = all[0] & 0xFF;
                verHi = all[1] & 0xFF;
                verLo = all[2] & 0xFF;
                int recLen = ((all[3] & 0xFF) << 8) | (all[4] & 0xFF);
                if (all.length < 5 + recLen) {
                    break;
                }
                byte[] body = new byte[recLen];
                System.arraycopy(all, 5, body, 0, recLen);
                byte[] rest = new byte[all.length - 5 - recLen];
                System.arraycopy(all, 5 + recLen, rest, 0, rest.length);
                recordBuf.reset();
                recordBuf.write(rest, 0, rest.length);

                if (type == 20) {
                    writeRecord(out, type, body);
                    raw = true;
                    break;
                }
                if (type == 22) {
                    byte[] emitted = rewriteHandshake(body);
                    if (emitted.length > 0) {
                        writeRecord(out, type, emitted);
                    }
                } else {
                    writeRecord(out, type, body);
                }
            }
            lastLength = out.size();
            return out.toByteArray();
        }

        private byte[] rewriteHandshake(byte[] body) {
            hsBuf.write(body, 0, body.length);
            ByteArrayOutputStream emitted = new ByteArrayOutputStream();
            while (true) {
                byte[] hb = hsBuf.toByteArray();
                if (hb.length < 4) {
                    break;
                }
                int msgType = hb[0] & 0xFF;
                int msgLen = ((hb[1] & 0xFF) << 16)
                        | ((hb[2] & 0xFF) << 8) | (hb[3] & 0xFF);
                if (hb.length < 4 + msgLen) {
                    break;
                }
                byte[] msg = new byte[4 + msgLen];
                System.arraycopy(hb, 0, msg, 0, 4 + msgLen);
                byte[] rest = new byte[hb.length - 4 - msgLen];
                System.arraycopy(hb, 4 + msgLen, rest, 0, rest.length);
                hsBuf.reset();
                hsBuf.write(rest, 0, rest.length);

                if (tamper == Tamper.CERT_LIST_SHORT && msgType == 11) {
                    // certificate_list length at offset 4..6, reduce by 1
                    int listLen = ((msg[4] & 0xFF) << 16)
                            | ((msg[5] & 0xFF) << 8) | (msg[6] & 0xFF);
                    listLen -= 1;
                    msg[4] = (byte) (listLen >> 16);
                    msg[5] = (byte) (listLen >> 8);
                    msg[6] = (byte) listLen;
                    certTampered++;
                } else if (tamper == Tamper.CERTVERIFY_TRAILING
                        && msgType == 15) {
                    // append 2 trailing bytes and update the heading length
                    byte[] padded = new byte[msg.length + 2];
                    System.arraycopy(msg, 0, padded, 0, msg.length);
                    padded[msg.length] = 0x12;
                    padded[msg.length + 1] = 0x34;
                    msgLen += 2;
                    padded[1] = (byte) (msgLen >> 16);
                    padded[2] = (byte) (msgLen >> 8);
                    padded[3] = (byte) msgLen;
                    msg = padded;
                    certVerifyTampered++;
                } else if (tamper == Tamper.EMPTY_COMPRESSION
                        && msgType == 1) {
                    // ClientHello: version(2) random(32) session_id
                    // cipher_suites compression_methods
                    int p = 4 + 2 + 32;
                    int sidLen = msg[p] & 0xFF;
                    p += 1 + sidLen;
                    int csLen = ((msg[p] & 0xFF) << 8) | (msg[p + 1] & 0xFF);
                    p += 2 + csLen;
                    // compression_methods<1..2^8-1>: set the length to 0
                    // and drop the following byte, keep lengths consistent
                    byte[] shrunk = new byte[msg.length - 1];
                    System.arraycopy(msg, 0, shrunk, 0, p);
                    shrunk[p] = 0;
                    System.arraycopy(msg, p + 2, shrunk, p + 1,
                            msg.length - (p + 2));
                    msgLen -= 1;
                    shrunk[1] = (byte) (msgLen >> 16);
                    shrunk[2] = (byte) (msgLen >> 8);
                    shrunk[3] = (byte) msgLen;
                    msg = shrunk;
                    compressionTampered++;
                }
                emitted.write(msg, 0, msg.length);
            }
            return emitted.toByteArray();
        }

        private void writeRecord(ByteArrayOutputStream out, int type, byte[] body) {
            out.write(type);
            out.write(verHi);
            out.write(verLo);
            out.write((body.length >> 8) & 0xFF);
            out.write(body.length & 0xFF);
            out.write(body, 0, body.length);
        }
    }
}