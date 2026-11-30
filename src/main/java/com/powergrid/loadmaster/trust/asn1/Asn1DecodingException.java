package com.powergrid.loadmaster.trust.asn1;

/** DER/BER 解析失败。输入是可能被攻击者控制的信任库文件，解析失败按完整性故障处理。 */
public class Asn1DecodingException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    public Asn1DecodingException(String message) {
        super(message);
    }

    public Asn1DecodingException(String message, Throwable cause) {
        super(message, cause);
    }
}
