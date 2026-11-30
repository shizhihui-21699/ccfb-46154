package com.powergrid.loadmaster.trust.config;

/**
 * 信任库口令供应器。口令绝不允许出现在命令行参数、日志或系统属性里，
 * 由实现方从环境变量、密钥管理系统或受控权限文件读取。
 */
@FunctionalInterface
public interface PasswordSupplier {

    /**
     * 返回口令字符数组的新副本，调用方在用完后负责 {@code Arrays.fill} 清零。
     */
    char[] getPassword();
}
