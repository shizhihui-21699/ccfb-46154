package com.powergrid.loadmaster.trust.config;

import com.powergrid.loadmaster.trust.TrustStoreConfigurationException;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;

/**
 * 常用口令供应器。所有方式都不回读、不打印口令内容。
 */
public final class PasswordSuppliers {

    private PasswordSuppliers() {
    }

    /** 从环境变量读取（例如 LOADMASTER_TRUSTSTORE_PASSWORD）。 */
    public static PasswordSupplier fromEnv(String envName) {
        return () -> {
            String value = System.getenv(envName);
            if (value == null || value.isEmpty()) {
                throw new TrustStoreConfigurationException(
                        "环境变量 " + envName + " 未设置或为空：禁止使用空口令加载信任库");
            }
            return value.toCharArray();
        };
    }

    /**
     * 从受控文件读取单行口令。文件应由操作系统权限严格保护（建议 0400、属主为主站服务账号）。
     */
    public static PasswordSupplier fromFile(Path passwordFile) {
        return () -> {
            if (!Files.isRegularFile(passwordFile)) {
                throw new TrustStoreConfigurationException(
                        "口令文件不存在: " + passwordFile);
            }
            try {
                String content = Files.readString(passwordFile).strip();
                if (content.isEmpty()) {
                    throw new TrustStoreConfigurationException(
                            "口令文件内容为空: " + passwordFile);
                }
                return content.toCharArray();
            } catch (TrustStoreConfigurationException e) {
                throw e;
            } catch (Exception e) {
                throw new TrustStoreConfigurationException(
                        "读取口令文件失败: " + passwordFile + " (" + e.getClass().getSimpleName() + ")", e);
            }
        };
    }

    /** 直接给定口令（仅用于测试；生产环境禁止硬编码）。 */
    public static PasswordSupplier of(char[] password) {
        return () -> {
            if (password == null || password.length == 0) {
                throw new TrustStoreConfigurationException("口令为 null 或空：禁止无口令加载信任库");
            }
            return Arrays.copyOf(password, password.length);
        };
    }}
