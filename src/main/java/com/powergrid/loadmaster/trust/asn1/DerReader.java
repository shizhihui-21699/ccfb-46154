package com.powergrid.loadmaster.trust.asn1;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * 最小化 DER/BER 读取器，只支持识别 PKCS#12 PFX 结构所需的 TLV/SEQUENCE/OID/INTEGER。
 * 不引入 BouncyCastle 等运行时依赖：主站生产代码只使用 JDK，所有解析对畸形输入 fail-fast。
 *
 * <p>同时支持 DER 定长与 BER 不定长（0x80 + End-of-Contents 00 00）——
 * RFC 7292 的 AuthSafe 是 BER 编码，现实中的 PFX 文件可能使用不定长，
 * 只认 DER 会把合法文件误判为篡改。</p>
 */
public final class DerReader {

    public static final int TAG_INTEGER = 0x02;
    public static final int TAG_OCTET_STRING = 0x04;
    public static final int TAG_OID = 0x06;
    public static final int TAG_SEQUENCE = 0x30;
    private static final int CONSTRUCTED_BIT = 0x20;
    private static final int LENGTH_INDEFINITE = 0x80;

    private final byte[] data;
    private int pos;

    private DerReader(byte[] data) {
        this.data = data;
    }

    /** 一个 DER/BER TLV 节点；value 区间为 [offset, offset+length)，不含 EOC。 */
    public record Tlv(int tag, int offset, int length, byte[] data) {

        public byte[] value() {
            return Arrays.copyOfRange(data, offset, offset + length);
        }
    }

    /** 读取字节数组的第一个 TLV，并要求消费完整个数组（外层结构不允许带 trailing 数据）。 */
    public static Tlv parseSingle(byte[] der) {
        DerReader reader = new DerReader(der);
        Tlv tlv = reader.readTlv();
        if (reader.pos != der.length) {
            throw new Asn1DecodingException("BER/DER 结构尾部存在多余字节，拒绝解析");
        }
        return tlv;
    }

    /** 枚举一个 SEQUENCE/SET 节点的直接子节点。 */
    public static List<Tlv> children(Tlv parent) {
        if ((parent.tag() & 0x1F) != 0x10) {
            throw new Asn1DecodingException("期望 SEQUENCE/SET，实际 tag=0x" + Integer.toHexString(parent.tag()));
        }
        List<Tlv> out = new ArrayList<>();
        int end = parent.offset() + parent.length();
        int cursor = parent.offset();
        while (cursor < end) {
            DerReader reader = new DerReader(Arrays.copyOfRange(parent.data(), cursor, end));
            Tlv child = reader.readTlv();
            int consumed = reader.pos;
            out.add(new Tlv(child.tag(), cursor + child.offset(), child.length(), parent.data()));
            cursor += consumed;
        }
        if (cursor != end) {
            throw new Asn1DecodingException("SEQUENCE 子节点长度越界");
        }
        return out;
    }

    /** 解析 INTEGER 节点的值（按大端无符号处理，PFX version 只有 3，足够使用）。 */
    public static long integerValue(Tlv tlv) {
        if (tlv.tag() != TAG_INTEGER) {
            throw new Asn1DecodingException("期望 INTEGER，实际 tag=0x" + Integer.toHexString(tlv.tag()));
        }
        long v = 0;
        for (int i = tlv.offset(); i < tlv.offset() + tlv.length(); i++) {
            v = (v << 8) | (tlv.data()[i] & 0xFFL);
        }
        return v;
    }

    /** 把 OID 内容字节解码成点分字符串，例如 2A 86 48 86 F7 0D 01 07 01 -> 1.2.840.113549.1.7.1。 */
    public static String oidToString(Tlv tlv) {
        if (tlv.tag() != TAG_OID) {
            throw new Asn1DecodingException("期望 OID，实际 tag=0x" + Integer.toHexString(tlv.tag()));
        }
        byte[] oid = tlv.value();
        if (oid.length == 0) {
            throw new Asn1DecodingException("OID 内容为空");
        }
        StringBuilder sb = new StringBuilder();
        int first = oid[0] & 0xFF;
        if (first < 40) {
            sb.append('0').append('.').append(first);
        } else if (first < 80) {
            sb.append('1').append('.').append(first - 40);
        } else {
            // 第一弧为 2，剩余值参与 base128 续接
            sb.append("2.");
            sb.append(first - 80);
        }
        long value = 0;
        for (int i = 1; i < oid.length; i++) {
            int b = oid[i] & 0xFF;
            value = (value << 7) | (b & 0x7F);
            if ((b & 0x80) == 0) {
                sb.append('.').append(value);
                value = 0;
            }
        }
        return sb.toString();
    }

    private Tlv readTlv() {
        if (pos >= data.length) {
            throw new Asn1DecodingException("输入过短，无法读取 tag");
        }
        int tag = data[pos++] & 0xFF;
        int firstLengthByte = data[pos++] & 0xFF;

        if (firstLengthByte == LENGTH_INDEFINITE) {
            return readIndefinite(tag);
        }
        int length = readDefiniteLength(firstLengthByte);
        int offset = pos;
        long end = (long) offset + length;
        if (end > data.length) {
            throw new Asn1DecodingException("TLV 长度超出输入边界");
        }
        pos += length;
        return new Tlv(tag, offset, length, data);
    }

    /**
     * BER 不定长：构造类型的内容持续到同层 End-of-Contents（00 00）。
     * 递归读取子 TLV 以跳过嵌套的不定长结构，原始不定长单元不允许出现在 PFX 中。
     */
    private Tlv readIndefinite(int tag) {
        if ((tag & CONSTRUCTED_BIT) == 0) {
            throw new Asn1DecodingException(
                    "原始类型使用 BER 不定长编码，PFX 中不允许，tag=0x" + Integer.toHexString(tag));
        }
        int contentStart = pos;
        while (true) {
            if (pos + 1 >= data.length) {
                throw new Asn1DecodingException("不定长结构缺少 End-of-Contents");
            }
            if ((data[pos] & 0xFF) == 0 && (data[pos + 1] & 0xFF) == 0) {
                int contentLength = pos - contentStart;
                pos += 2; // 消费 EOC
                return new Tlv(tag, contentStart, contentLength, data);
            }
            readTlv(); // 递归消费一个完整子 TLV（其自身可能也是不定长）
        }
    }

    private int readDefiniteLength(int first) {
        if ((first & 0x80) == 0) {
            return first;
        }
        int numBytes = first & 0x7F;
        if (numBytes == 0) {
            // 0x80 已在 readTlv 中作为不定长处理，这里不会到达
            throw new Asn1DecodingException("非法定长字节 0x80");
        }
        if (numBytes > 4) {
            throw new Asn1DecodingException("不支持的 BER/DER 长度字节数: " + numBytes);
        }
        int length = 0;
        for (int i = 0; i < numBytes; i++) {
            if (pos >= data.length) {
                throw new Asn1DecodingException("长度字段被截断");
            }
            length = (length << 8) | (data[pos++] & 0xFF);
        }
        if (length < 0) {
            throw new Asn1DecodingException("长度超出 int 范围");
        }
        return length;
    }
}
