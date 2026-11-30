package com.powergrid.loadmaster.trust.asn1;

import com.powergrid.loadmaster.trust.asn1.DerReader.Tlv;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class DerReaderTest {

    @Test
    void parsesDefiniteLengthSequence() {
        // SEQUENCE { INTEGER(7) }  => 30 03 02 01 07
        byte[] der = {0x30, 0x03, 0x02, 0x01, 0x07};
        Tlv seq = DerReader.parseSingle(der);
        assertEquals(DerReader.TAG_SEQUENCE, seq.tag());
        List<Tlv> children = DerReader.children(seq);
        assertEquals(1, children.size());
        assertEquals(7, DerReader.integerValue(children.get(0)));
    }

    @Test
    void parsesBerIndefiniteLengthSequenceWithEoc() {
        // 30 80 [02 01 03] 00 00 —— BER 不定长 SEQUENCE
        byte[] ber = {0x30, (byte) 0x80, 0x02, 0x01, 0x03, 0x00, 0x00};
        Tlv seq = DerReader.parseSingle(ber);
        assertEquals(DerReader.TAG_SEQUENCE, seq.tag());
        List<Tlv> children = DerReader.children(seq);
        assertEquals(1, children.size());
        assertEquals(3, DerReader.integerValue(children.get(0)));
    }

    @Test
    void parsesNestedIndefiniteLength() {
        // 外层不定长 SEQUENCE { 内层不定长 SEQUENCE { INTEGER(9) } }
        byte[] ber = {
                0x30, (byte) 0x80,
                0x30, (byte) 0x80,
                0x02, 0x01, 0x09,
                0x00, 0x00,
                0x00, 0x00
        };
        Tlv outer = DerReader.parseSingle(ber);
        Tlv inner = DerReader.children(outer).get(0);
        assertEquals(9, DerReader.integerValue(DerReader.children(inner).get(0)));
    }

    @Test
    void rejectsIndefiniteLengthOnPrimitiveOctetString() {
        // OCTET STRING 是原始类型，不允许不定长
        byte[] bad = {0x04, (byte) 0x80, 0x00, 0x00};
        assertThrows(Asn1DecodingException.class, () -> DerReader.parseSingle(bad));
    }

    @Test
    void rejectsTruncatedInput() {
        assertThrows(Asn1DecodingException.class,
                () -> DerReader.parseSingle(new byte[] {0x30, 0x05, 0x02, 0x01}));
        assertThrows(Asn1DecodingException.class,
                () -> DerReader.parseSingle(new byte[] {0x30, (byte) 0x82, 0x01}));
    }

    @Test
    void rejectsTrailingBytes() {
        byte[] withTrailer = {0x30, 0x03, 0x02, 0x01, 0x07, 0x42};
        assertThrows(Asn1DecodingException.class, () -> DerReader.parseSingle(withTrailer));
    }

    @Test
    void decodesKnownOid() {
        // 1.2.840.113549.1.7.1 (id-data)
        byte[] oidContent = {0x2A, (byte) 0x86, 0x48, (byte) 0x86, (byte) 0xF7, 0x0D, 0x01, 0x07, 0x01};
        byte[] der = new byte[oidContent.length + 2];
        der[0] = 0x06;
        der[1] = (byte) oidContent.length;
        System.arraycopy(oidContent, 0, der, 2, oidContent.length);
        Tlv oid = DerReader.parseSingle(der);
        assertEquals("1.2.840.113549.1.7.1", DerReader.oidToString(oid));
    }
}
