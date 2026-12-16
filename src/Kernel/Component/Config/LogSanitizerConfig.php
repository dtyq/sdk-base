<?php

declare(strict_types=1);
/**
 * Copyright (c) The Magic , Distributed under the software license
 */

namespace Dtyq\SdkBase\Kernel\Component\Config;

use Closure;

/**
 * 日志脱敏配置值对象。
 */
class LogSanitizerConfig
{
    private const MASK_MODE_FULL = 'full';

    private const MASK_MODE_PARTIAL = 'partial';

    private const DEFAULT_MASK = '***';

    private const DEFAULT_SENSITIVE_HEADERS = [
        'authorization',
        'proxy-authorization',
        'cookie',
        'set-cookie',
        'x-api-key',
        'api-key',
        'x-access-token',
        'access-token',
        'token',
    ];

    /**
     * 敏感字段名，按 normalizeFieldName 归一化后比较：AccessKeyId、access_key_id、accessKeyId 视为同一个字段。
     * 对象存储临时凭证的各家字段名都要登记，它们会出现在文件服务、STS 接口的响应和预签名 URL 的查询参数里。
     */
    private const DEFAULT_SENSITIVE_FIELDS = [
        'password',
        'passwd',
        'pwd',
        'secret',
        'client_secret',
        'access_token',
        'refresh_token',
        'token',
        'api_key',
        'apikey',
        'ak',
        'sk',
        'private_key',
        // 对象存储访问密钥：TOS、OSS、S3、OBS 的 SDK 和 STS 响应各用不同写法。
        'access_key_id',
        'access_key',
        'access_id',
        'oss_access_key_id',
        'secret_access_key',
        'secret_key',
        // 表单直传和预签名 URL 的签名凭证，签名有效期内可直接上传或下载对象。
        'x-tos-credential',
        'x-amz-credential',
    ];

    /**
     * 归一化后以这些词结尾的字段同样视为敏感，覆盖没有逐个登记的凭证字段。
     *
     * | 字段名                                         | 命中的结尾 |
     * | SessionToken、SecurityToken、sts_token          | token      |
     * | x-acs-dingtalk-access-token、x-tos-security-token | token      |
     * | AccessKeySecret、app_secret、accessSecret      | secret     |
     * | signature、X-Amz-Signature、x-tos-signature    | signature  |
     *
     * 不包含 key、credential：对象路径（key）和整组凭证（temporary_credential）里有排查要用的
     * 路径、目录和过期时间，只对其中的密钥字段打码。
     */
    private const SENSITIVE_FIELD_SUFFIXES = [
        'token',
        'secret',
        'password',
        'signature',
    ];

    private bool $enabled;

    private string $mask;

    private string $maskMode;

    private int $visiblePrefixLength;

    private int $visibleSuffixLength;

    private array $sensitiveHeaders;

    private array $sensitiveFields;

    private ?Closure $filter;

    /**
     * 初始化默认日志脱敏规则，并合并调用方传入的扩展配置。
     *
     * @param array<string, mixed> $config
     */
    public function __construct(array $config = [])
    {
        $this->enabled = (bool) ($config['enabled'] ?? true);
        $this->mask = is_string($config['mask'] ?? null) ? $config['mask'] : self::DEFAULT_MASK;
        $maskMode = is_string($config['mask_mode'] ?? null) ? $config['mask_mode'] : self::MASK_MODE_PARTIAL;
        $this->maskMode = in_array($maskMode, [self::MASK_MODE_FULL, self::MASK_MODE_PARTIAL], true)
            ? $maskMode
            : self::MASK_MODE_FULL;
        $this->visiblePrefixLength = max(0, (int) ($config['visible_prefix_length'] ?? 3));
        $this->visibleSuffixLength = max(0, (int) ($config['visible_suffix_length'] ?? 3));
        $this->sensitiveHeaders = $this->normalizeNames(array_merge(
            self::DEFAULT_SENSITIVE_HEADERS,
            is_array($config['sensitive_headers'] ?? null) ? $config['sensitive_headers'] : []
        ), static fn (string $name): string => strtolower($name));
        $this->sensitiveFields = $this->normalizeNames(array_merge(
            self::DEFAULT_SENSITIVE_FIELDS,
            is_array($config['sensitive_fields'] ?? null) ? $config['sensitive_fields'] : []
        ), self::normalizeFieldName(...));
        $this->filter = is_callable($config['filter'] ?? null) ? ($config['filter'])(...) : null;
    }

    /**
     * 判断日志脱敏是否启用。
     */
    public function isEnabled(): bool
    {
        return $this->enabled;
    }

    /**
     * 获取敏感信息替换文本。
     */
    public function getMask(): string
    {
        return $this->mask;
    }

    /**
     * 按配置的完整或部分模式生成脱敏后的字段值。
     */
    public function maskValue(mixed $value): mixed
    {
        if ($this->maskMode !== self::MASK_MODE_PARTIAL) {
            return $this->mask;
        }
        if (is_array($value)) {
            return array_map(fn (mixed $item): mixed => $this->maskValue($item), $value);
        }
        if (! is_string($value)) {
            return $this->mask;
        }

        $visibleLength = $this->visiblePrefixLength + $this->visibleSuffixLength;
        if ($value === '' || strlen($value) <= $visibleLength) {
            return $this->mask;
        }

        $prefix = $this->visiblePrefixLength > 0 ? substr($value, 0, $this->visiblePrefixLength) : '';
        $suffix = $this->visibleSuffixLength > 0 ? substr($value, -$this->visibleSuffixLength) : '';
        return $prefix . $this->mask . $suffix;
    }

    /**
     * 判断指定 Header 是否属于敏感 Header。
     * 除登记的 Header 外，按字段规则判断，例如钉钉的 x-acs-dingtalk-access-token。
     */
    public function isSensitiveHeader(string $name): bool
    {
        return in_array(strtolower($name), $this->sensitiveHeaders, true) || $this->isSensitiveField($name);
    }

    /**
     * 判断指定字段是否属于敏感字段：归一化后命中登记的字段名，或以敏感词结尾。
     */
    public function isSensitiveField(string $name): bool
    {
        $normalized = self::normalizeFieldName($name);
        if (in_array($normalized, $this->sensitiveFields, true)) {
            return true;
        }
        foreach (self::SENSITIVE_FIELD_SUFFIXES as $suffix) {
            if (str_ends_with($normalized, $suffix)) {
                return true;
            }
        }

        return false;
    }

    /**
     * 获取调用方配置的日志过滤回调。
     */
    public function getFilter(): ?Closure
    {
        return $this->filter;
    }

    /**
     * 将配置名称规范化为去重的字符串列表。
     *
     * @param array<mixed> $names
     * @param callable(string): string $normalizer
     * @return string[]
     */
    private function normalizeNames(array $names, callable $normalizer): array
    {
        $normalized = [];
        foreach ($names as $name) {
            if (is_string($name) && $name !== '') {
                $normalized[] = $normalizer($name);
            }
        }

        return array_values(array_unique($normalized));
    }

    /**
     * 字段名转小写并去掉下划线和短横线，使驼峰、下划线、短横线三种写法得到同一个名字。
     * 例：AccessKeyId、access_key_id、access-key-id 都得到 accesskeyid。
     */
    private static function normalizeFieldName(string $name): string
    {
        return str_replace(['_', '-'], '', strtolower($name));
    }
}
