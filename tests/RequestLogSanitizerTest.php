<?php

declare(strict_types=1);
/**
 * Copyright (c) The Magic , Distributed under the software license
 */

namespace Dtyq\SdkBase\Tests;

use Dtyq\SdkBase\Kernel\Component\Config\LogSanitizerConfig;
use Dtyq\SdkBase\Kernel\Component\Logger\LoggerProxy;
use Dtyq\SdkBase\Kernel\Component\Logger\LogSanitizer;
use Dtyq\SdkBase\SdkBase;
use GuzzleHttp\Client;
use GuzzleHttp\Psr7\Request;
use GuzzleHttp\Psr7\Response;
use Mockery;
use PHPUnit\Framework\TestCase;
use Psr\Http\Client\ClientInterface;
use Psr\Log\AbstractLogger;
use Psr\Log\LoggerInterface;

/**
 * 请求日志敏感信息过滤测试。
 *
 * @internal
 * @coversNothing
 */
class RequestLogSanitizerTest extends TestCase
{
    /**
     * 验证专用日志脱敏器可以独立创建。
     */
    public function testCreateLogSanitizer(): void
    {
        $sanitizer = new LogSanitizer(new LogSanitizerConfig());

        $this->assertInstanceOf(LogSanitizer::class, $sanitizer);
    }

    /**
     * 验证日志脱敏默认开启。
     */
    public function testSanitizerIsEnabledByDefault(): void
    {
        $sanitizer = new LogSanitizer(new LogSanitizerConfig());

        $context = $sanitizer->sanitize('info', 'test', [
            'token' => 'plain-token',
        ]);

        $this->assertSame('pla***ken', $context['token']);
    }

    /**
     * 验证关闭脱敏后保留原始日志且不执行自定义过滤回调。
     */
    public function testSanitizerCanBeDisabled(): void
    {
        $filterCalled = false;
        $sanitizer = new LogSanitizer(new LogSanitizerConfig([
            'enabled' => false,
            'filter' => static function (string $level, string $message, array $context) use (&$filterCalled): array {
                $filterCalled = true;
                return [];
            },
        ]));

        $context = $sanitizer->sanitize('info', 'test', [
            'token' => 'plain-token',
        ]);

        $this->assertSame('plain-token', $context['token']);
        $this->assertFalse($filterCalled);
    }

    /**
     * 验证部分脱敏模式保留字符串首尾并替换中间内容。
     */
    public function testSanitizerSupportsPartialMask(): void
    {
        $sanitizer = new LogSanitizer(new LogSanitizerConfig([
            'mask_mode' => 'partial',
            'mask' => '***',
            'visible_prefix_length' => 3,
            'visible_suffix_length' => 4,
        ]));

        $context = $sanitizer->sanitize('info', 'test', [
            'token' => 'AKLTMzc1OTM3YzUyNzE2',
            'headers' => [
                'Authorization' => ['Bearer very-sensitive-token'],
            ],
            'uri' => 'https://example.com/api?access_token=query-sensitive-token',
        ]);

        $this->assertSame('AKL***NzE2', $context['token']);
        $this->assertSame(['Bea***oken'], $context['headers']['Authorization']);
        $this->assertStringContainsString('access_token=que%2A%2A%2Aoken', $context['uri']);
    }

    /**
     * 验证部分脱敏模式不会暴露过短的敏感字符串。
     */
    public function testPartialMaskFullyMasksShortValue(): void
    {
        $sanitizer = new LogSanitizer(new LogSanitizerConfig([
            'mask_mode' => 'partial',
            'mask' => '***',
            'visible_prefix_length' => 3,
            'visible_suffix_length' => 3,
        ]));

        $context = $sanitizer->sanitize('info', 'test', ['token' => '123456']);

        $this->assertSame('***', $context['token']);
    }

    /**
     * 验证默认规则能够过滤 Header、查询参数与 JSON 字段。
     */
    public function testDefaultSanitizerFiltersCommonSensitiveValues(): void
    {
        $logger = new MemoryLogger();
        $loggerProxy = new LoggerProxy('test_sdk', $logger, new LogSanitizerConfig([
            'sensitive_headers' => ['x-business-secret'],
            'sensitive_fields' => ['mobile'],
        ]));

        $loggerProxy->info('client_request', [
            'method' => 'POST',
            'uri' => 'https://example.com/api?access_token=query-token&name=test',
            'options' => [
                'headers' => [
                    'Authorization' => 'Bearer token',
                    'Token' => 'header-token',
                    'X-Business-Secret' => 'business-secret',
                    'Content-Type' => 'application/json',
                ],
                'body' => json_encode([
                    'password' => 'password-value',
                    'mobile' => '13800000000',
                    'name' => 'test',
                ], JSON_THROW_ON_ERROR),
            ],
            'content' => json_encode([
                'refresh_token' => 'refresh-token',
                'code' => 0,
            ], JSON_THROW_ON_ERROR),
        ]);
        $context = $logger->records[0]['context'];

        $this->assertSame('Bea***ken', $context['options']['headers']['Authorization']);
        $this->assertSame('hea***ken', $context['options']['headers']['Token']);
        $this->assertSame('bus***ret', $context['options']['headers']['X-Business-Secret']);
        $this->assertSame('application/json', $context['options']['headers']['Content-Type']);
        $this->assertStringContainsString('access_token=que%2A%2A%2Aken', $context['uri']);
        $this->assertSame([
            'password' => 'pas***lue',
            'mobile' => '138***000',
            'name' => 'test',
        ], json_decode($context['options']['body'], true, 512, JSON_THROW_ON_ERROR));
        $this->assertSame([
            'refresh_token' => 'ref***ken',
            'code' => 0,
        ], json_decode($context['content'], true, 512, JSON_THROW_ON_ERROR));
    }

    /**
     * 验证文件服务返回的对象存储临时凭证在响应日志中打码，过期时间、目录等排查字段保留。
     */
    public function testTemporaryCredentialFieldsAreMaskedInResponseContent(): void
    {
        $sanitizer = new LogSanitizer(new LogSanitizerConfig());

        $context = $sanitizer->sanitize('info', 'client_request', [
            'uri' => 'https://file-service.example/api/temporary-credential',
            'elapsed_time' => 12.5,
            'options' => [
                'headers' => ['request-id' => 'cloudfile_abc123', 'token' => 'file-service-token'],
                'json' => ['platform' => 'tos', 'key' => 'app-key', 'policy' => ['dir' => 'org/app/']],
            ],
            'content' => json_encode([
                'code' => 1000,
                'data' => [
                    'platform' => 'tos',
                    'temporary_credential' => [
                        'host' => 'https://bucket.example',
                        'dir' => 'org/app/',
                        'expires' => 3600,
                        'credentials' => [
                            'AccessKeyId' => 'AKLTsyntheticAccessKeyId',
                            'SecretAccessKey' => 'syntheticSecretAccessKeyValue',
                            'SessionToken' => 'syntheticSessionTokenValue',
                            'ExpiredTime' => '2026-12-15T12:00:00Z',
                        ],
                    ],
                ],
            ], JSON_THROW_ON_ERROR),
        ]);

        $this->assertSame('cloudfile_abc123', $context['options']['headers']['request-id']);
        $this->assertSame('fil***ken', $context['options']['headers']['token']);
        $this->assertSame('app-key', $context['options']['json']['key']);
        $this->assertSame(12.5, $context['elapsed_time']);
        $content = json_decode($context['content'], true, 512, JSON_THROW_ON_ERROR);
        $credential = $content['data']['temporary_credential'];
        $this->assertSame([
            'AccessKeyId' => 'AKL***yId',
            'SecretAccessKey' => 'syn***lue',
            'SessionToken' => 'syn***lue',
            'ExpiredTime' => '2026-12-15T12:00:00Z',
        ], $credential['credentials']);
        $this->assertSame('https://bucket.example', $credential['host']);
        $this->assertSame('org/app/', $credential['dir']);
        $this->assertSame(3600, $credential['expires']);
    }

    /**
     * 验证各家对象存储凭证的驼峰、下划线、短横线写法都会打码，对象路径和策略不受影响。
     */
    public function testCredentialFieldNamesMatchAcrossNamingStyles(): void
    {
        $sanitizer = new LogSanitizer(new LogSanitizerConfig());

        $context = $sanitizer->sanitize('info', 'test', [
            'credential' => [
                'access_key_id' => 'synthetic-access-key-id',
                'access_key_secret' => 'synthetic-access-key-secret',
                'sts_token' => 'synthetic-sts-token',
                'accessKey' => 'synthetic-access-key',
                'secretKey' => 'synthetic-secret-key',
                'securityToken' => 'synthetic-security-token',
                'accessid' => 'synthetic-access-id',
                'signature' => 'synthetic-signature',
                'x-tos-signature' => 'synthetic-tos-signature',
                'x-tos-credential' => 'synthetic-tos-credential',
                'policy' => 'eyJleHBpcmF0aW9uIjoiMjAyNiJ9',
                'key' => 'org/app/file.txt',
                'max_tokens' => 1024,
            ],
        ]);

        $this->assertSame([
            'access_key_id' => 'syn***-id',
            'access_key_secret' => 'syn***ret',
            'sts_token' => 'syn***ken',
            'accessKey' => 'syn***key',
            'secretKey' => 'syn***key',
            'securityToken' => 'syn***ken',
            'accessid' => 'syn***-id',
            'signature' => 'syn***ure',
            'x-tos-signature' => 'syn***ure',
            'x-tos-credential' => 'syn***ial',
            'policy' => 'eyJleHBpcmF0aW9uIjoiMjAyNiJ9',
            'key' => 'org/app/file.txt',
            'max_tokens' => 1024,
        ], $context['credential']);
    }

    /**
     * 验证以 token、secret 结尾的 Header 和预签名 URL 的签名参数会打码。
     */
    public function testTokenHeadersAndPresignedUrlSignaturesAreMasked(): void
    {
        $sanitizer = new LogSanitizer(new LogSanitizerConfig());

        $context = $sanitizer->sanitize('info', 'client_request', [
            'uri' => 'https://bucket.example/a.txt?X-Amz-Expires=3600&X-Amz-Credential=AKIDsynthetic%2F20261215&X-Amz-Security-Token=synthetic-session&X-Amz-Signature=synthetic-signature',
            'options' => [
                'headers' => [
                    'x-acs-dingtalk-access-token' => 'synthetic-dingtalk-token',
                    'X-App-Secret' => 'synthetic-app-secret',
                    'Content-Type' => 'application/json',
                ],
            ],
        ]);

        $this->assertSame('syn***ken', $context['options']['headers']['x-acs-dingtalk-access-token']);
        $this->assertSame('syn***ret', $context['options']['headers']['X-App-Secret']);
        $this->assertSame('application/json', $context['options']['headers']['Content-Type']);
        $this->assertStringContainsString('X-Amz-Expires=3600', $context['uri']);
        $this->assertStringNotContainsString('synthetic-session', $context['uri']);
        $this->assertStringNotContainsString('synthetic-signature', $context['uri']);
        $this->assertStringNotContainsString('AKIDsynthetic%2F20261215', $context['uri']);
    }

    /**
     * 验证调用方追加的字段名同样按归一化规则匹配。
     */
    public function testCustomSensitiveFieldsMatchAcrossNamingStyles(): void
    {
        $sanitizer = new LogSanitizer(new LogSanitizerConfig([
            'mask_mode' => 'full',
            'sensitive_fields' => ['contact_phone'],
        ]));

        $context = $sanitizer->sanitize('info', 'test', [
            'contactPhone' => '13800000000',
            'name' => 'test',
        ]);

        $this->assertSame(['contactPhone' => '***', 'name' => 'test'], $context);
    }

    /**
     * 验证配置回调能够分别处理请求和响应日志。
     */
    public function testClientRequestUsesDefaultAndCustomSanitizers(): void
    {
        $request = new Request(
            'POST',
            'https://example.com/api?token=query-token',
            [
                'Authorization' => 'Bearer token',
                'Content-Type' => 'application/json',
            ],
            json_encode(['prompt' => 'sensitive prompt'], JSON_THROW_ON_ERROR)
        );
        $client = Mockery::mock(Client::class);
        $client->allows()->sendRequest($request)->andReturn(new Response(200, [], '{"code":0}'));
        $logger = new MemoryLogger();
        $container = new Container();
        $container->set(ClientInterface::class, $client);
        $container->set(LoggerInterface::class, $logger);
        $sdkBase = new SdkBase($container, [
            'sdk_name' => 'test_sdk',
            'exception_class' => BusinessException::class,
            'log_sanitizer' => [
                'filter' => static function (string $level, string $message, array $context): array {
                    if ($level === 'info' && $message === 'client_request') {
                        $context['options']['body'] = '[BUSINESS_REDACTED]';
                        $context['content'] = '[RESPONSE_REDACTED]';
                    }
                    return $context;
                },
            ],
        ]);

        $sdkBase->getClientRequest()->sendRequest($request);

        $context = $logger->records[0]['context'];
        $this->assertSame(['Bea***ken'], $context['options']['header']['Authorization']);
        $this->assertStringContainsString('token=que%2A%2A%2Aken', $context['uri']);
        $this->assertSame('[BUSINESS_REDACTED]', $context['options']['body']);
        $this->assertSame('[RESPONSE_REDACTED]', $context['content']);
    }
}

/**
 * 用于断言结构化日志内容的内存日志器。
 */
class MemoryLogger extends AbstractLogger
{
    public array $records = [];

    /**
     * 保存日志级别、消息和上下文供测试断言。
     * @param mixed $level
     * @param mixed $message
     */
    public function log($level, $message, array $context = []): void
    {
        $this->records[] = [
            'level' => $level,
            'message' => $message,
            'context' => $context,
        ];
    }
}
