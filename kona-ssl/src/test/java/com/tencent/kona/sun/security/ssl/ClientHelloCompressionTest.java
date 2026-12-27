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

package com.tencent.kona.sun.security.ssl;

import org.junit.jupiter.api.Test;

import static com.tencent.kona.sun.security.ssl.ClientHello.ClientHelloMessage.canNegotiateNullCompression;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

public class ClientHelloCompressionTest {

    @Test
    public void tls12RequiresNullButAllowsOtherMethods() {
        assertTrue(canNegotiateNullCompression(ProtocolVersion.TLS12, new byte[]{0}));
        assertTrue(canNegotiateNullCompression(ProtocolVersion.TLS12, new byte[]{1, 0}));
        assertFalse(canNegotiateNullCompression(ProtocolVersion.TLS12, new byte[]{1}));
    }

    @Test
    public void tls13RequiresExactlyOneNullMethod() {
        assertTrue(canNegotiateNullCompression(ProtocolVersion.TLS13, new byte[]{0}));
        assertFalse(canNegotiateNullCompression(ProtocolVersion.TLS13, new byte[]{1, 0}));
        assertFalse(canNegotiateNullCompression(ProtocolVersion.TLS13, new byte[]{0, 0}));
        assertFalse(canNegotiateNullCompression(ProtocolVersion.TLS13, new byte[]{1}));
    }
}
