import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'package:flutter/foundation.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:encrypt/encrypt.dart' as enc;
import 'package:celechron/services/diagnostic_log_service.dart';
import 'package:celechron/design/captcha_input.dart';
import 'package:celechron/design/reauth_input.dart';
import 'package:celechron/utils/global.dart';
import '../zjuServices/exceptions.dart';
import '../zjuServices/response_utils.dart';

/// 解析自杭师大 `reAuthCheck/reAuthLoginView.do` 页面的二次安全验证元数据。
class HznuReAuthPageInfo {
  final String service;
  final String reAuthType;
  final String isMultifactor;
  final String isSleepAccount;
  final int ipAnomaly;
  final String reAuthUserId;
  final String? pwdEncryptSalt;
  final bool noneAuthType;
  final String? noneAuthTypeDec;
  final bool hasNoticeTrustBtn;
  final List<ReAuthMethodOption> availableInteractiveMethods;

  const HznuReAuthPageInfo({
    required this.service,
    required this.reAuthType,
    required this.isMultifactor,
    required this.isSleepAccount,
    required this.ipAnomaly,
    required this.reAuthUserId,
    this.pwdEncryptSalt,
    required this.noneAuthType,
    this.noneAuthTypeDec,
    required this.hasNoticeTrustBtn,
    required this.availableInteractiveMethods,
  });
}

typedef HznuReAuthPromptHandler = Future<bool> Function({
  required String initialType,
  required List<ReAuthMethodOption> methods,
  required Future<ReAuthSendResult> Function(String reAuthType) onSendCode,
  required Future<String?> Function(
    String reAuthType,
    String code,
    bool trustDevice,
  ) onSubmit,
  required Future<String?> Function(String targetType) onSwitchMethod,
  required bool showTrustOption,
  String? description,
});

class _ActiveHznuSsoCookie {
  final Cookie cookie;
  final DateTime expiresAt;

  _ActiveHznuSsoCookie(this.cookie, this.expiresAt);
}

class _HznuLoginKey {
  final HttpClient httpClient;
  final String username;

  const _HznuLoginKey(this.httpClient, this.username);

  @override
  bool operator ==(Object other) =>
      other is _HznuLoginKey &&
      identical(httpClient, other.httpClient) &&
      username == other.username;

  @override
  int get hashCode => Object.hash(identityHashCode(httpClient), username);
}

/// 杭州师范大学金智统一身份认证（Authserver）服务管理类。
/// 实现了官方前端 AES-128-CBC 动态加盐加密认证握手与 SSO 会话管理。
class HznuAuth {
  static const _secureStorage = FlutterSecureStorage();
  static const _processCookieLifetime = Duration(minutes: 5);
  static final Map<_HznuLoginKey, Future<Cookie?>> _pendingLogins = {};
  static final Map<_HznuLoginKey, _ActiveHznuSsoCookie> _activeCookies = {};
  static final Map<String, Uri> _initialTicketUris = {};
  static final Map<String, Map<String, String>> _trustCookiesByUser = {};

  /// 仅供单元测试注入二次验证弹窗回调（避免单测依赖 Flutter Navigator UI）
  @visibleForTesting
  static HznuReAuthPromptHandler? reAuthPromptOverride;

  static const Set<String> _ephemeralAuthCookieNames = {
    'jsessionid',
    'route',
    'castgc',
    'hznu_ticket',
    'org.springframework.web.servlet.i18n.cookielocaleresolver.locale',
  };

  static const Map<String, ({String label, String? authCodeTypeName})>
      _interactiveReAuthMeta = {
    '3': (label: '手机动态码', authCodeTypeName: 'reAuthDynamicCodeType'),
    '11': (label: '邮箱验证码', authCodeTypeName: 'reAuthEmailDynamicCodeType'),
    '10': (label: 'OTP 动态令牌', authCodeTypeName: null),
    '4': (label: '企业微信动态码', authCodeTypeName: 'reAuthWChatDynamicCodeType'),
    '5': (label: '今日校园动态码', authCodeTypeName: 'reAuthCpdailyDynamicCodeType'),
    '12': (label: '钉钉验证码', authCodeTypeName: 'reAuthDingTalkDynamicCodeType'),
    '13': (label: 'WeLink 验证码', authCodeTypeName: 'reAuthWeLinkDynamicCodeType'),
    '15': (
      label: '公众号验证码',
      authCodeTypeName: 'reAuthWeChatServiceDynamicCodeType',
    ),
  };

  static const List<String> _preferredInteractiveOrder = [
    '3',
    '11',
    '10',
    '12',
    '4',
    '5',
    '15',
    '13',
  ];

  /// 杭师大教务管理系统基地址（校内网与 aTrust 实测仅开放 HTTP 80 端口，443 端口超时）
  static const String jwxtBaseUrl = 'http://jwxt.hznu.edu.cn';

  /// 杭师大教务正方 V9.0 统一身份认证真实回调路径（来源于「采用统一身份认证登录」入口）
  static const String jwxtSsoPath = '/sso/jznewsixlogin';

  /// 杭师大统一身份认证基地址
  static const String casBaseUrl = 'https://authserver.hznu.edu.cn';

  /// 统一请求 User-Agent（桌面端模板，保证 GET/POST 一致且避免重复 header）
  static const String desktopUserAgent =
      'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 '
      '(KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36';

  /// 附带教务 SSO 回调服务的统一认证登录入口 URI（严格按标准 URL 编码 service）
  static final Uri casServiceLoginUri =
      buildServiceLoginUri(Uri.parse('$jwxtBaseUrl$jwxtSsoPath'));

  /// 附带教务 SSO 回调服务的统一认证登录入口字符串
  static String get casServiceLoginUrl => casServiceLoginUri.toString();

  static const String _aesChars =
      'ABCDEFGHJKMNPQRSTWXYZabcdefhijkmnprstwxyz2345678';

  @visibleForTesting
  static Uri buildServiceLoginUri(Uri service) => Uri.https(
        'authserver.hznu.edu.cn',
        '/authserver/login',
        {'service': service.toString()},
      );

  /// 生成随机指定长度混淆字符串（与官方 encrypt.js randomString 算法一致）
  static String _randomString(int length, [Random? random]) {
    final rnd = random ?? Random.secure();
    return List.generate(
      length,
      (_) => _aesChars[rnd.nextInt(_aesChars.length)],
    ).join();
  }

  /// 杭师大官方 AES-128-CBC 动态加盐加密算法（与 encrypt.js encryptPassword 完全等价）
  @visibleForTesting
  static String encryptPassword(
    String password,
    String salt, {
    String? prefixOverride,
    String? ivOverride,
  }) {
    final cleanSalt = salt.trim();
    if (cleanSalt.isEmpty) return password;
    final prefix = prefixOverride ?? _randomString(64);
    final ivStr = ivOverride ?? _randomString(16);
    final plainText = prefix + password;

    final key = enc.Key.fromUtf8(cleanSalt);
    final iv = enc.IV.fromUtf8(ivStr);
    final encrypter = enc.Encrypter(
      enc.AES(key, mode: enc.AESMode.cbc, padding: 'PKCS7'),
    );
    final encrypted = encrypter.encrypt(plainText, iv: iv);
    return encrypted.base64;
  }

  /// 判断 Cookie 是否真实有效（过滤 `CASTGC=; Max-Age=0` 等服务端下发的删除 Cookie）
  @visibleForTesting
  static bool isActiveCookie(Cookie cookie, {DateTime? now}) {
    if (cookie.value.isEmpty) return false;
    if (cookie.maxAge != null && cookie.maxAge! <= 0) return false;
    final current = now ?? DateTime.now();
    if (cookie.expires != null && !cookie.expires!.isAfter(current)) {
      return false;
    }
    return true;
  }

  /// 将响应头中的 Set-Cookie 安全合并到会话 Cookie 容器（自动清理 Max-Age=0 / 空值删除项）。
  /// 同一份响应中若同时下发了某 Cookie 的有效值与另一路径的 Max-Age=0 删除项，
  /// 必须保留该响应中的有效 Cookie，避免误删刚签发的 CASTGC。
  static void _mergeCookies(
      Map<String, Cookie> jar, Iterable<Cookie> incoming) {
    final now = DateTime.now();
    final activeInBatch = <String, Cookie>{};
    final deletedInBatch = <String>{};
    for (final c in incoming) {
      if (isActiveCookie(c, now: now)) {
        activeInBatch[c.name] = Cookie(c.name, c.value)..path = c.path;
      } else {
        // 学校会单独清理 /authserver/ 下的旧票据，不能删除 /authserver 的新票据。
        final path = jar[c.name]?.path;
        if (path != null && c.path != null && path != c.path) continue;
        deletedInBatch.add(c.name);
      }
    }
    for (final name in deletedInBatch) {
      if (!activeInBatch.containsKey(name)) {
        jar.remove(name);
      }
    }
    jar.addAll(activeInBatch);
  }

  /// 从 HTML 中定位账号密码登录表单区块（避免误提取二维码/FIDO 表单的隐藏字段）
  static String _extractPasswordFormSection(String html) {
    final pwdFormMatch = RegExp(
      r'''<form\b[^>]*\bid=["']pwdFromId["'][^>]*>([\s\S]*?)</form>''',
      caseSensitive: false,
    ).firstMatch(html);
    if (pwdFormMatch != null) {
      return pwdFormMatch.group(0)!;
    }
    final pwdDivMatch = RegExp(
      r'''<div\b[^>]*\bid=["']pwdLoginDiv["'][^>]*>([\s\S]*?)</div>\s*</div>''',
      caseSensitive: false,
    ).firstMatch(html);
    if (pwdDivMatch != null) {
      return pwdDivMatch.group(0)!;
    }
    return html;
  }

  /// 属性顺序无关地提取 `<input>` 隐藏字段的 `value`
  @visibleForTesting
  static String? extractHiddenInputValue(
    String html,
    String fieldName, {
    bool preferPasswordForm = true,
  }) {
    final scopes = preferPasswordForm
        ? <String>[_extractPasswordFormSection(html), html]
        : <String>[html];
    final inputTagPattern = RegExp(r'<input\b[^>]*>', caseSensitive: false);
    final escapedName = RegExp.escape(fieldName);
    final attrMatchPattern = RegExp(
      '\\b(?:id|name)\\s*=\\s*["\']$escapedName["\']',
      caseSensitive: false,
    );
    final valuePattern = RegExp(
      r'''\bvalue\s*=\s*(?:"([^"]*)"|'([^']*)')''',
      caseSensitive: false,
    );

    for (final scope in scopes) {
      for (final match in inputTagPattern.allMatches(scope)) {
        final tag = match.group(0)!;
        if (!attrMatchPattern.hasMatch(tag)) continue;
        final valMatch = valuePattern.firstMatch(tag);
        if (valMatch != null) {
          return valMatch.group(1) ?? valMatch.group(2) ?? '';
        }
      }
    }
    return null;
  }

  /// 兼容 PC/移动端/不同主题属性顺序，提取动态 AES 加密盐值
  @visibleForTesting
  static String? extractPwdEncryptSalt(String html) {
    for (final key in const ['pwdEncryptSalt', 'pwdDefaultEncryptSalt']) {
      final fromInput = extractHiddenInputValue(html, key);
      if (fromInput != null && fromInput.trim().isNotEmpty) {
        return fromInput.trim();
      }
    }
    final jsSaltMatch = RegExp(
      r'''(?:pwdDefaultEncryptSalt|pwdEncryptSalt)\s*=\s*["']([^"']+)["']''',
    ).firstMatch(html);
    if (jsSaltMatch != null && jsSaltMatch.group(1)!.trim().isNotEmpty) {
      return jsSaltMatch.group(1)!.trim();
    }
    return null;
  }

  /// 提取页面所有错误提示中的第一条非空文案（避免被 FIDO 表单中的空 showErrorTip 遮蔽）
  @visibleForTesting
  static String? extractErrorMessage(String html) {
    final patterns = <RegExp>[
      RegExp(
        r'''<span\b[^>]*\bid=["']showErrorTip["'][^>]*>([\s\S]*?)</span>''',
        caseSensitive: false,
      ),
      RegExp(
        r'''<[^>]*\bclass=["'][^"']*\bform-error\b[^"']*["'][^>]*>([\s\S]*?)</[^>]+>''',
        caseSensitive: false,
      ),
      RegExp(
        r'''<div\b[^>]*\bid=["']formErrorTip["'][^>]*>([\s\S]*?)</div>''',
        caseSensitive: false,
      ),
    ];

    for (final pattern in patterns) {
      for (final match in pattern.allMatches(html)) {
        final text = (match.group(1) ?? '')
            .replaceAll(RegExp(r'<[^>]*>'), '')
            .replaceAll('&nbsp;', ' ')
            .replaceAll(RegExp(r'\s+'), ' ')
            .trim();
        if (text.isNotEmpty) {
          return text;
        }
      }
    }
    return null;
  }

  /// 判断目标 URI 是否是杭师大统一认证的二次安全验证页面（reAuthLoginView.do）
  @visibleForTesting
  static bool isReAuthLoginUri(Uri uri) {
    final pathLower = uri.path.toLowerCase();
    return pathLower.contains('/reauthcheck/reauthloginview') ||
        pathLower.contains('reauthloginview.do');
  }

  /// 判断重定向目标是否是外部业务站点带 CAS ticket 的真实回调（绝不把 authserver 内部跳转误判为 ticket）
  @visibleForTesting
  static bool isExternalTicketRedirect(Uri uri) {
    if (uri.host.isEmpty) return false;
    if (uri.host.toLowerCase() == 'authserver.hznu.edu.cn') return false;
    if (isReAuthLoginUri(uri)) return false;
    return uri.queryParameters['ticket']?.isNotEmpty == true ||
        uri.query.contains('ticket=');
  }

  /// 根据 `reAuth.js` 映射表获取动态码发送接口所需的 `authCodeTypeName`
  @visibleForTesting
  static String? authCodeTypeNameFor(String reAuthType) =>
      _interactiveReAuthMeta[reAuthType]?.authCodeTypeName;

  static String? _extractJsParam(String html, String key) {
    final escaped = RegExp.escape(key);
    final patterns = <RegExp>[
      RegExp(
        '(?:\\b$escaped|["\']$escaped["\'])\\s*:\\s*(?:"([^"]*)"|\'([^\']*)\'|(\\d+|true|false))',
      ),
      RegExp(
        'reAuthParams\\.$escaped\\s*=\\s*(?:"([^"]*)"|\'([^\']*)\'|(\\d+|true|false))',
      ),
    ];
    for (final pattern in patterns) {
      final match = pattern.firstMatch(html);
      if (match != null) {
        return (match.group(1) ?? match.group(2) ?? match.group(3) ?? '')
            .trim();
      }
    }
    return extractHiddenInputValue(html, key, preferPasswordForm: false);
  }

  static ReAuthMethodOption? _methodOptionFor(String type, {String? label}) {
    final meta = _interactiveReAuthMeta[type];
    if (meta == null) return null;
    final cleanLabel =
        (label != null && label.trim().isNotEmpty) ? label.trim() : meta.label;
    return ReAuthMethodOption(
      type: type,
      label: cleanLabel,
      requiresSendButton: meta.authCodeTypeName != null,
    );
  }

  /// 解析杭师大 `reAuthCheck/reAuthLoginView.do` 页面中的 `reAuthParams` 与可用验证方式
  @visibleForTesting
  static HznuReAuthPageInfo parseReAuthPage(
    String html,
    Uri pageUri, {
    required String fallbackUsername,
    required String fallbackService,
    String? fallbackSalt,
  }) {
    final rawService = _extractJsParam(html, 'service');
    final service = (rawService != null && rawService.isNotEmpty)
        ? rawService.replaceAll(r'\/', '/')
        : (pageUri.queryParameters['service']?.trim().isNotEmpty == true
            ? pageUri.queryParameters['service']!.trim()
            : fallbackService);

    final reAuthType = _extractJsParam(html, 'reAuthType') ?? '';
    final isMultifactorRaw = _extractJsParam(html, 'isMultifactor') ?? 'true';
    final isMultifactor =
        isMultifactorRaw.isEmpty ? 'true' : isMultifactorRaw.toLowerCase();
    final isSleepAccount = _extractJsParam(html, 'isSleepAccount') ?? '0';
    final ipAnomaly = int.tryParse(_extractJsParam(html, 'ipAnomaly') ?? '') ?? 0;
    final rawUserId = _extractJsParam(html, 'reAuthUserId');
    final reAuthUserId =
        (rawUserId != null && rawUserId.isNotEmpty) ? rawUserId : fallbackUsername;
    final salt = _extractJsParam(html, 'pwdEncryptSalt') ??
        extractPwdEncryptSalt(html) ??
        fallbackSalt;
    final noneAuthType = (_extractJsParam(html, 'noneAuthType') ?? '') == '1';
    final noneAuthTypeDec = _extractJsParam(html, 'noneAuthTypeDec');
    final hasNoticeTrustBtn = RegExp(
      r'''\bid\s*=\s*["']noticeTrustBtn["']''',
      caseSensitive: false,
    ).hasMatch(html);

    final discovered = <String, ReAuthMethodOption>{};

    void tryAddType(String? type, [String? label]) {
      if (type == null || type.isEmpty) return;
      final opt = _methodOptionFor(type, label: label);
      if (opt != null && !discovered.containsKey(type)) {
        discovered[type] = opt;
      }
    }

    // 1. 当前激活的 reAuthType 若属于动态码/OTP，先收录
    tryAddType(reAuthType);

    // 2. 扫描 PC 端平铺 Tab / 更多下拉 / 经典下拉菜单中的可选验证方式
    final tagPattern = RegExp(
      r'''<[^>]+(?:reauth-tab-item|reauth-tab-more-item|changeReAuthTypes|changeReAuthType|handlePcTabClick|handleMoreItemClick)[^>]*>''',
      caseSensitive: false,
    );
    final dataTypePat = RegExp(r'''data-type\s*=\s*["']([^"']+)["']''');
    final idPat = RegExp(r'''\bid\s*=\s*["']([^"']+)["']''');
    final dataNamePat = RegExp(r'''data-name\s*=\s*["']([^"']+)["']''');
    for (final match in tagPattern.allMatches(html)) {
      final tag = match.group(0)!;
      final type = dataTypePat.firstMatch(tag)?.group(1)?.trim() ??
          idPat.firstMatch(tag)?.group(1)?.trim();
      final name = dataNamePat.firstMatch(tag)?.group(1)?.trim();
      tryAddType(type, name);
    }

    // 按常用优先级排序（短信动态码 > 邮箱 > OTP > 钉钉/企业微信等）
    final ordered = <ReAuthMethodOption>[];
    if (discovered.containsKey(reAuthType)) {
      ordered.add(discovered[reAuthType]!);
    }
    for (final pref in _preferredInteractiveOrder) {
      if (pref != reAuthType && discovered.containsKey(pref)) {
        ordered.add(discovered[pref]!);
      }
    }

    return HznuReAuthPageInfo(
      service: service,
      reAuthType: reAuthType,
      isMultifactor: isMultifactor,
      isSleepAccount: isSleepAccount,
      ipAnomaly: ipAnomaly,
      reAuthUserId: reAuthUserId,
      pwdEncryptSalt: salt,
      noneAuthType: noneAuthType,
      noneAuthTypeDec: noneAuthTypeDec,
      hasNoticeTrustBtn: hasNoticeTrustBtn,
      availableInteractiveMethods: ordered,
    );
  }

  static Future<Map<String, Cookie>> _loadTrustCookies(String username) async {
    final normalized = username.trim();
    if (normalized.isEmpty) return <String, Cookie>{};
    final result = <String, Cookie>{};
    final inMemory = _trustCookiesByUser[normalized];
    if (inMemory != null) {
      inMemory.forEach((k, v) {
        if (v.isNotEmpty) result[k] = Cookie(k, v);
      });
      return result;
    }
    try {
      final raw =
          await _secureStorage.read(key: 'hznu_trust_cookies_$normalized');
      if (raw != null && raw.isNotEmpty) {
        final decoded = jsonDecode(raw);
        if (decoded is Map) {
          final loaded = <String, String>{};
          decoded.forEach((k, v) {
            final key = k.toString();
            final val = v.toString();
            if (key.isNotEmpty && val.isNotEmpty) {
              loaded[key] = val;
              result[key] = Cookie(key, val);
            }
          });
          _trustCookiesByUser[normalized] = loaded;
        }
      }
    } on Object {
      // 安全存储读取失败不影响正常登录流程
    }
    return result;
  }

  static Future<void> _saveTrustCookies(
    String username,
    Map<String, Cookie> sessionCookies,
  ) async {
    final normalized = username.trim();
    if (normalized.isEmpty) return;
    final trustMap = Map<String, String>.from(
      _trustCookiesByUser[normalized] ?? const <String, String>{},
    );
    var changed = false;
    sessionCookies.forEach((name, cookie) {
      if (_ephemeralAuthCookieNames.contains(name.toLowerCase())) return;
      if (!isActiveCookie(cookie)) return;
      if (trustMap[name] != cookie.value) {
        trustMap[name] = cookie.value;
        changed = true;
      }
    });
    if (!changed || trustMap.isEmpty) return;
    _trustCookiesByUser[normalized] = trustMap;
    try {
      await _secureStorage.write(
        key: 'hznu_trust_cookies_$normalized',
        value: jsonEncode(trustMap),
      );
    } on Object {
      // 持久化失败仍保留内存态信任 Cookie
    }
  }

  @visibleForTesting
  static Future<void> clearTrustCookies(String username) async {
    final normalized = username.trim();
    _trustCookiesByUser.remove(normalized);
    try {
      await _secureStorage.delete(key: 'hznu_trust_cookies_$normalized');
    } on Object {
      // 安全存储清理异常时忽略
    }
  }

  /// 取出并消费一次本次登录已颁发的初始 ticket 回调地址
  static Uri? takeInitialTicketUrl(Cookie ssoCookie) {
    return _initialTicketUris.remove('${ssoCookie.name}:${ssoCookie.value}');
  }

  /// 使用有效的 CASTGC 向统一认证中心申请一张全新的一次性 CAS Service Ticket 回调地址
  static Future<Uri> getServiceCallback(
    HttpClient httpClient,
    Cookie castgcCookie,
    Uri service, {
    String context = '杭师大 CAS service 登录',
    String? username,
  }) async {
    final uri = buildServiceLoginUri(service);
    final req = await httpClient.getUrl(uri).timeout(
          const Duration(seconds: 8),
          onTimeout: () => throw requestTimeout('$context超时'),
        );
    req.followRedirects = false;
    req.headers.set(HttpHeaders.userAgentHeader, desktopUserAgent);
    if (username != null && username.trim().isNotEmpty) {
      final trust = await _loadTrustCookies(username);
      req.cookies.addAll(trust.values);
    }
    req.cookies.add(Cookie(castgcCookie.name, castgcCookie.value));

    final resp = await req.close().timeout(
          const Duration(seconds: 8),
          onTimeout: () => throw requestTimeout('$context响应超时'),
        );
    final location = resp.headers.value(HttpHeaders.locationHeader);
    final statusCode = resp.statusCode;
    final body = await readResponseBody(resp, context: context);

    DiagnosticLogService.instance.record(
      module: 'HznuAuth',
      operation: 'casService',
      requestUri: uri,
      statusCode: statusCode,
      location: location,
      message: '申请教务 ticket 响应已读取',
    );

    if (isHttpRedirectStatus(statusCode) &&
        location != null &&
        location.isNotEmpty) {
      final callback = uri.resolve(location);
      if (isReAuthLoginUri(callback)) {
        throw AuthenticationExpiredException(
          '$context：学校要求二次安全验证，请前往「设置」重新登录完成验证',
          details: '重定向至 ${sanitizedRequestUri(callback)}',
        );
      }
      if (isExternalTicketRedirect(callback)) {
        return callback;
      }
    }

    if (statusCode == HttpStatus.ok ||
        statusCode == HttpStatus.unauthorized ||
        statusCode == HttpStatus.forbidden) {
      throw AuthenticationExpiredException(
        '$context：未获得 CAS ticket，统一认证会话可能已过期',
        details: 'HTTP $statusCode；响应摘要：${responseSummary(body)}',
      );
    }
    throw ExceptionWithMessage(
      '$context：请求失败 (HTTP $statusCode)',
      details: '响应摘要：${responseSummary(body)}',
    );
  }

  /// 检测当前网络环境是否能正常访问杭师大统一认证中心
  static Future<({bool reachable, String message})> checkNetworkAvailability(
      HttpClient httpClient) async {
    try {
      final request = await httpClient.getUrl(casServiceLoginUri).timeout(
            const Duration(seconds: 8),
            onTimeout: () => throw const SocketException('连接杭师大认证中心超时'),
          );
      request.followRedirects = false;
      request.headers.set(HttpHeaders.userAgentHeader, desktopUserAgent);
      final response = await request.close().timeout(
            const Duration(seconds: 8),
            onTimeout: () => throw const SocketException('响应超时'),
          );
      await response.drain<void>();
      if (response.statusCode >= 200 && response.statusCode < 400) {
        return (reachable: true, message: '杭师大统一认证服务连接正常');
      }
      return (
        reachable: false,
        message: '统一认证服务响应异常 (HTTP ${response.statusCode})，可能正处于系统维护期'
      );
    } on SocketException catch (_) {
      return (
        reachable: false,
        message: '无法访问杭师大统一认证中心，请检查手机网络连接。'
      );
    } on Object catch (e) {
      return (
        reachable: false,
        message: '网络检测失败：$e'
      );
    }
  }

  /// 获取或复用有效的 SSO Cookie（仅缓存可复用的 CASTGC，绝不缓存一次性 ticket）
  static Future<Cookie?> getSsoCookie(
      HttpClient httpClient, String username, String password) async {
    final normalizedUser = username.trim();
    final key = _HznuLoginKey(httpClient, normalizedUser);
    final active = _activeSsoCookie(key);
    if (active != null) {
      return active;
    }

    final pending = _pendingLogins[key];
    if (pending != null) return await pending;

    final login = _doLogin(httpClient, normalizedUser, password);
    _pendingLogins[key] = login;
    try {
      final cookie = await login;
      if (cookie != null &&
          cookie.name == 'CASTGC' &&
          isActiveCookie(cookie)) {
        _activeCookies[key] = _ActiveHznuSsoCookie(
          cookie,
          DateTime.now().add(_processCookieLifetime),
        );
      }
      return cookie;
    } finally {
      if (identical(_pendingLogins[key], login)) {
        _pendingLogins.remove(key);
      }
    }
  }

  static Cookie? _activeSsoCookie(_HznuLoginKey key) {
    final active = _activeCookies[key];
    if (active == null) return null;
    if (DateTime.now().isBefore(active.expiresAt)) {
      return active.cookie;
    }
    _activeCookies.remove(key);
    return null;
  }

  static Future<void> clearCachedSsoCookie(String username) async {
    final normalized = username.trim();
    _activeCookies.removeWhere(
        (key, _) => key.username == normalized || key.username == username);
    _initialTicketUris.clear();
    await _secureStorage.delete(key: 'hznu_sso_cookie_$normalized');
  }

  /// 检测指定账号当前是否需要安全验证码或尚未激活
  static Future<({bool isNeed, bool isNeedActive})> _checkNeedCaptcha(
    HttpClient httpClient,
    String username,
    Map<String, Cookie> sessionCookies,
    Uri refererUri,
  ) async {
    try {
      final checkUri = Uri.https(
        'authserver.hznu.edu.cn',
        '/authserver/checkNeedCaptcha.htl',
        {
          'username': username,
          '_': DateTime.now().millisecondsSinceEpoch.toString(),
        },
      );
      final req = await httpClient.getUrl(checkUri).timeout(
            const Duration(seconds: 5),
            onTimeout: () => throw requestTimeout(),
          );
      req.followRedirects = false;
      req.headers
        ..set(HttpHeaders.userAgentHeader, desktopUserAgent)
        ..set(HttpHeaders.refererHeader, refererUri.toString())
        ..set('X-Requested-With', 'XMLHttpRequest');
      req.cookies.addAll(sessionCookies.values);
      final resp = await req.close().timeout(
            const Duration(seconds: 5),
            onTimeout: () => throw requestTimeout(),
          );
      _mergeCookies(sessionCookies, resp.cookies);
      final text = await readResponseBody(resp, context: '检测验证码需求');
      final data = jsonDecode(text);
      if (data is Map) {
        return (
          isNeed: data['isNeed'] == true,
          isNeedActive: data['isNeedActive'] == true,
        );
      }
    } on Object catch (error, stackTrace) {
      DiagnosticLogService.instance.record(
        level: CelechronLogLevel.warning,
        module: 'HznuAuth',
        operation: 'checkNeedCaptcha',
        error: error,
        stackTrace: stackTrace,
        message: '验证码检测接口调用失败，将继续尝试登录',
      );
    }
    return (isNeed: false, isNeedActive: false);
  }

  /// 获取杭师大统一认证验证码图片字节流
  static Future<Uint8List> _fetchCaptcha(
    HttpClient httpClient,
    Map<String, Cookie> sessionCookies,
    Uri refererUri,
  ) async {
    final captchaUri = Uri.parse(
        '$casBaseUrl/authserver/getCaptcha.htl?${DateTime.now().millisecondsSinceEpoch}');
    final req = await httpClient.getUrl(captchaUri).timeout(
          const Duration(seconds: 8),
          onTimeout: () => throw requestTimeout('杭师大验证码加载超时'),
        );
    req.followRedirects = false;
    req.headers
      ..set(HttpHeaders.userAgentHeader, desktopUserAgent)
      ..set(HttpHeaders.refererHeader, refererUri.toString());
    req.cookies.addAll(sessionCookies.values);
    final resp = await req.close().timeout(
          const Duration(seconds: 8),
          onTimeout: () => throw requestTimeout('杭师大验证码响应超时'),
        );
    _mergeCookies(sessionCookies, resp.cookies);
    if (resp.statusCode != 200) {
      await resp.drain<void>();
      throw LoginException('获取杭师大验证码失败 (HTTP ${resp.statusCode})');
    }
    return await consolidateHttpClientResponseBytes(resp);
  }

  /// 将表单数据严格按 application/x-www-form-urlencoded 标准进行百分号转义
  static String _encodeFormData(Map<String, String> data) {
    return data.entries
        .map((e) =>
            '${Uri.encodeQueryComponent(e.key)}=${Uri.encodeQueryComponent(e.value)}')
        .join('&');
  }

  static void _stashInitialTicket(Cookie cookie, Uri ticketUri) {
    if (_initialTicketUris.length >= 16) {
      _initialTicketUris.clear();
    }
    _initialTicketUris['${cookie.name}:${cookie.value}'] = ticketUri;
  }

  static Future<({int statusCode, String? location, String body})>
      _postAuthForm(
    HttpClient httpClient,
    Uri uri,
    Map<String, String> formData,
    Map<String, Cookie> sessionCookies, {
    required Uri refererUri,
    required String context,
  }) async {
    final req = await httpClient.postUrl(uri).timeout(
          const Duration(seconds: 8),
          onTimeout: () => throw requestTimeout('$context超时'),
        );
    req.followRedirects = false;
    req.headers
      ..contentType = ContentType(
        'application',
        'x-www-form-urlencoded',
        charset: 'utf-8',
      )
      ..set(HttpHeaders.userAgentHeader, desktopUserAgent)
      ..set(HttpHeaders.refererHeader, refererUri.toString())
      ..set('Origin', casBaseUrl)
      ..set(HttpHeaders.acceptHeader, 'application/json, text/javascript, */*; q=0.01')
      ..set('X-Requested-With', 'XMLHttpRequest');
    req.cookies.addAll(sessionCookies.values);

    final encoded = utf8.encode(_encodeFormData(formData));
    req.contentLength = encoded.length;
    req.add(encoded);

    final resp = await req.close().timeout(
          const Duration(seconds: 8),
          onTimeout: () => throw requestTimeout('$context响应超时'),
        );
    _mergeCookies(sessionCookies, resp.cookies);
    final location = resp.headers.value(HttpHeaders.locationHeader);
    final body = await readResponseBody(resp, context: context);
    return (statusCode: resp.statusCode, location: location, body: body);
  }

  /// 完整执行杭师大统一认证二次安全验证（`reAuthCheck/reAuthLoginView.do` ->
  /// `reAuthSubmit.do` -> `/authserver/login?service=...`），对齐官方 `reAuth.js`。
  static Future<Cookie> _completeReAuth({
    required HttpClient httpClient,
    required Uri reAuthUri,
    required Map<String, Cookie> sessionCookies,
    required String username,
    required String password,
    required String? fallbackSalt,
    required Uri refererUri,
  }) async {
    // 1. 拉取 reAuthLoginView.do 页面，解析 reAuthParams 与可用验证方式
    final preservedCastgc = sessionCookies['CASTGC'] != null &&
            isActiveCookie(sessionCookies['CASTGC']!)
        ? sessionCookies['CASTGC']
        : null;
    final hadExtraCookies = sessionCookies.keys.any((k) => k != 'CASTGC');

    Future<({int statusCode, String? location, String body})> fetchReAuthView({
      required bool castgcOnly,
    }) async {
      final req = await httpClient.getUrl(reAuthUri).timeout(
            const Duration(seconds: 8),
            onTimeout: () => throw requestTimeout('加载二次安全验证页超时'),
          );
      req.followRedirects = false;
      req.headers.set(HttpHeaders.userAgentHeader, desktopUserAgent);
      if (!castgcOnly) {
        req.headers.set(HttpHeaders.refererHeader, refererUri.toString());
        req.cookies.addAll(sessionCookies.values);
      } else if (preservedCastgc != null) {
        req.cookies.add(Cookie(preservedCastgc.name, preservedCastgc.value));
      }
      final sentCookieNames = req.cookies.map((c) => c.name).join(',');

      final resp = await req.close().timeout(
            const Duration(seconds: 8),
            onTimeout: () => throw requestTimeout('二次安全验证页响应超时'),
          );
      final now = DateTime.now();
      final respCookieDiag = resp.cookies
          .map((c) => '${c.name}(${isActiveCookie(c, now: now) ? "ok" : "del"})')
          .join(',');
      if (castgcOnly) {
        sessionCookies.clear();
        if (preservedCastgc != null) {
          sessionCookies['CASTGC'] = preservedCastgc;
        }
      }
      _mergeCookies(sessionCookies, resp.cookies);
      final loc = resp.headers.value(HttpHeaders.locationHeader);

      DiagnosticLogService.instance.record(
        module: 'HznuAuth',
        operation: 'reAuthViewRaw',
        requestUri: reAuthUri,
        statusCode: resp.statusCode,
        location: loc,
        message: 'castgcOnly=$castgcOnly, sent=$sentCookieNames, '
            'respCookies=$respCookieDiag, jar=${sessionCookies.keys.join(",")}',
      );

      if (isHttpRedirectStatus(resp.statusCode) &&
          loc != null &&
          loc.isNotEmpty) {
        await resp.drain<void>();
        return (statusCode: resp.statusCode, location: loc, body: '');
      }
      final body = await readResponseBody(resp, context: '二次安全验证页');
      return (statusCode: resp.statusCode, location: loc, body: body);
    }

    Future<Cookie> finalizeAfterReAuth(
      Uri? directTicketUri,
      String targetService,
    ) async {
      await _saveTrustCookies(username, sessionCookies);
      Uri? ticketUri = directTicketUri;

      if (ticketUri == null) {
        final serviceUri = Uri.tryParse(targetService) ??
            Uri.parse('$jwxtBaseUrl$jwxtSsoPath');
        Uri loginUri = buildServiceLoginUri(serviceUri);

        for (var hop = 0; hop < 4; hop++) {
          final req = await httpClient.getUrl(loginUri).timeout(
                const Duration(seconds: 8),
                onTimeout: () => throw requestTimeout('二次验证后换取教务票据超时'),
              );
          req.followRedirects = false;
          req.headers
            ..set(HttpHeaders.userAgentHeader, desktopUserAgent)
            ..set(HttpHeaders.refererHeader, reAuthUri.toString());
          req.cookies.addAll(sessionCookies.values);

          final resp = await req.close().timeout(
                const Duration(seconds: 8),
                onTimeout: () => throw requestTimeout('二次验证后换取教务票据响应超时'),
              );
          _mergeCookies(sessionCookies, resp.cookies);
          await _saveTrustCookies(username, sessionCookies);
          final loc = resp.headers.value(HttpHeaders.locationHeader);
          await resp.drain<void>();

          DiagnosticLogService.instance.record(
            module: 'HznuAuth',
            operation: 'reAuthFinalize',
            requestUri: loginUri,
            statusCode: resp.statusCode,
            location: loc,
            message: 'hop=$hop, cookies=${sessionCookies.keys.join(",")}',
          );

          if (isHttpRedirectStatus(resp.statusCode) &&
              loc != null &&
              loc.isNotEmpty) {
            final nextUri = loginUri.resolve(loc);
            if (isExternalTicketRedirect(nextUri)) {
              ticketUri = nextUri;
              break;
            }
            if (isReAuthLoginUri(nextUri)) {
              throw LoginException(
                '二次安全验证尚未生效，请重试或先在手机浏览器打开 authserver.hznu.edu.cn 完成验证后再试。',
              );
            }
            if (nextUri.host.toLowerCase() == 'authserver.hznu.edu.cn') {
              loginUri = nextUri;
              continue;
            }
          }
          break;
        }
      }

      final activeCastgc = sessionCookies['CASTGC'];
      if (activeCastgc != null && isActiveCookie(activeCastgc)) {
        if (ticketUri != null) {
          _stashInitialTicket(activeCastgc, ticketUri);
        }
        return activeCastgc;
      }
      if (ticketUri != null) {
        final marker = Cookie(
          'hznu_ticket',
          'pending_${DateTime.now().microsecondsSinceEpoch}',
        );
        _stashInitialTicket(marker, ticketUri);
        return marker;
      }
      throw LoginException('二次安全验证后未能取得统一认证会话，请重新登录。');
    }

    var viewResult = await fetchReAuthView(castgcOnly: false);

    if (isHttpRedirectStatus(viewResult.statusCode) &&
        viewResult.location != null &&
        viewResult.location!.isNotEmpty) {
      final resolved = reAuthUri.resolve(viewResult.location!);
      if (isExternalTicketRedirect(resolved)) {
        return await finalizeAfterReAuth(
          resolved,
          '$jwxtBaseUrl$jwxtSsoPath',
        );
      }

      // 若 reAuthLoginView.do 跳回 /authserver/login 且 CASTGC 仍有效，先试探是否已免二次验证可直接换票
      final activeCastgc = sessionCookies['CASTGC'];
      if (resolved.host.toLowerCase() == 'authserver.hznu.edu.cn' &&
          resolved.path.toLowerCase().contains('/authserver/login') &&
          activeCastgc != null &&
          isActiveCookie(activeCastgc)) {
        final probeReq = await httpClient.getUrl(resolved).timeout(
              const Duration(seconds: 8),
              onTimeout: () => throw requestTimeout('二次验证跳转探测超时'),
            );
        probeReq.followRedirects = false;
        probeReq.headers.set(HttpHeaders.userAgentHeader, desktopUserAgent);
        probeReq.cookies.addAll(sessionCookies.values);
        final probeResp = await probeReq.close().timeout(
              const Duration(seconds: 8),
              onTimeout: () => throw requestTimeout('二次验证跳转探测响应超时'),
            );
        _mergeCookies(sessionCookies, probeResp.cookies);
        final probeLoc = probeResp.headers.value(HttpHeaders.locationHeader);
        await probeResp.drain<void>();
        if (isHttpRedirectStatus(probeResp.statusCode) &&
            probeLoc != null &&
            probeLoc.isNotEmpty) {
          final nextUri = resolved.resolve(probeLoc);
          if (isExternalTicketRedirect(nextUri)) {
            return await finalizeAfterReAuth(
              nextUri,
              '$jwxtBaseUrl$jwxtSsoPath',
            );
          }
        }
      }

      // 若携带登录前旧 JSESSIONID/route 导致 reAuth 页跳回 /authserver/login，
      // 仅携刚签发的 CASTGC 重试一次以拉取干净的二次验证页（实测可直出 200 HTML）。
      if (preservedCastgc != null && hadExtraCookies) {
        viewResult = await fetchReAuthView(castgcOnly: true);
        if (isHttpRedirectStatus(viewResult.statusCode) &&
            viewResult.location != null &&
            viewResult.location!.isNotEmpty) {
          final retryResolved = reAuthUri.resolve(viewResult.location!);
          if (isExternalTicketRedirect(retryResolved)) {
            return await finalizeAfterReAuth(
              retryResolved,
              '$jwxtBaseUrl$jwxtSsoPath',
            );
          }
          throw LoginException(
            '二次安全验证页发生了意外跳转 (${sanitizedRequestUri(retryResolved)})，请重新登录。',
          );
        }
      } else {
        throw LoginException(
          '二次安全验证页发生了意外跳转 (${sanitizedRequestUri(resolved)})，请重新登录。',
        );
      }
    }

    final viewHtml = viewResult.body;
    var info = parseReAuthPage(
      viewHtml,
      reAuthUri,
      fallbackUsername: username,
      fallbackService: '$jwxtBaseUrl$jwxtSsoPath',
      fallbackSalt: fallbackSalt,
    );

    DiagnosticLogService.instance.record(
      module: 'HznuAuth',
      operation: 'reAuthView',
      requestUri: reAuthUri,
      statusCode: viewResult.statusCode,
      message: 'reAuthType=${info.reAuthType}, '
          'isMultifactor=${info.isMultifactor}, '
          'ipAnomaly=${info.ipAnomaly}, '
          'isSleepAccount=${info.isSleepAccount}, '
          'hasNoticeBtn=${info.hasNoticeTrustBtn}, '
          'noneAuthType=${info.noneAuthType}, '
          'interactive=${info.availableInteractiveMethods.map((m) => m.type).join(",")}',
    );

    if (info.noneAuthType) {
      final tip = info.noneAuthTypeDec?.trim();
      throw LoginException(
        tip != null && tip.isNotEmpty
            ? '杭师大统一认证：$tip'
            : '当前账号未绑定可用的二次安全验证方式，请先在手机浏览器打开 authserver.hznu.edu.cn 完成手机号/邮箱绑定。',
      );
    }

    const expiredMessage = '二次验证会话已失效（206302），请取消后重新登录。';

    Future<({bool ok, String? errorMessage, Uri? directTicketUri})>
        submitReAuth({
      required String reAuthType,
      String encryptedPassword = '',
      String dynamicCode = '',
      String otpCode = '',
      required bool trustDevice,
    }) async {
      final submitUri =
          Uri.parse('$casBaseUrl/authserver/reAuthCheck/reAuthSubmit.do');
      final form = <String, String>{
        'service': info.service,
        'reAuthType': reAuthType,
        'isMultifactor': reAuthType == '19' ? 'true' : info.isMultifactor,
        'password': encryptedPassword,
        'dynamicCode': dynamicCode,
        'uuid': '',
        'answer1': '',
        'answer2': '',
        'otpCode': otpCode,
      };
      if (reAuthType == '19') {
        form['skipTmpReAuth'] = trustDevice ? 'true' : 'false';
      } else if (trustDevice &&
          (info.isSleepAccount.isEmpty || info.isSleepAccount == '0')) {
        form['skipTmpReAuth'] = 'true';
      }

      final res = await _postAuthForm(
        httpClient,
        submitUri,
        form,
        sessionCookies,
        refererUri: reAuthUri,
        context: '提交二次安全验证',
      );

      String code = '';
      String msg = '';
      try {
        final decoded = jsonDecode(res.body);
        if (decoded is Map) {
          code = decoded['code']?.toString() ?? '';
          msg = (decoded['msg'] ?? decoded['message'] ?? '').toString().trim();
          if (decoded['errCode']?.toString() == '206302') {
            return (ok: false, errorMessage: expiredMessage, directTicketUri: null);
          }
          final failed = code == 'reAuth_failed' ||
              code == 'reAuth_unauthorized' ||
              code == '0' ||
              decoded['success'] == false;
          DiagnosticLogService.instance.record(
            module: 'HznuAuth',
            operation: 'reAuthSubmit',
            requestUri: submitUri,
            statusCode: res.statusCode,
            location: res.location,
            message: 'reAuthType=$reAuthType, trust=$trustDevice, '
                'code=$code, cookies=${sessionCookies.keys.join(",")}',
          );
          if (failed) {
            return (
              ok: false,
              errorMessage: msg.isNotEmpty ? msg : '二次安全验证未通过，请核对后重试',
              directTicketUri: null,
            );
          }
          return (ok: true, errorMessage: null, directTicketUri: null);
        }
      } on FormatException {
        // 非 JSON 响应，按状态码和重定向兜底判断
      }

      DiagnosticLogService.instance.record(
        module: 'HznuAuth',
        operation: 'reAuthSubmit',
        requestUri: submitUri,
        statusCode: res.statusCode,
        location: res.location,
        message: 'reAuthType=$reAuthType, trust=$trustDevice, nonJson=true',
      );

      if (isHttpRedirectStatus(res.statusCode) &&
          res.location != null &&
          res.location!.isNotEmpty) {
        final next = submitUri.resolve(res.location!);
        return (
          ok: true,
          errorMessage: null,
          directTicketUri: isExternalTicketRedirect(next) ? next : null,
        );
      }
      if (res.statusCode >= 200 &&
          res.statusCode < 300 &&
          !res.body.contains('reAuth_failed') &&
          !res.body.contains('reAuth_unauthorized')) {
        return (ok: true, errorMessage: null, directTicketUri: null);
      }
      return (
        ok: false,
        errorMessage: '二次安全验证提交失败 (HTTP ${res.statusCode})',
        directTicketUri: null,
      );
    }

    Future<String?> switchReAuthType(String targetType) async {
      final switchUri =
          Uri.parse('$casBaseUrl/authserver/reAuthCheck/changeReAuthType.do');
      final res = await _postAuthForm(
        httpClient,
        switchUri,
        {
          'isMultifactor': info.isMultifactor,
          'reAuthType': targetType,
          'service': info.service,
        },
        sessionCookies,
        refererUri: reAuthUri,
        context: '切换二次验证方式',
      );
      try {
        final decoded = jsonDecode(res.body);
        if (decoded is Map) {
          if (decoded['errCode']?.toString() == '206302') return expiredMessage;
          final codeStr = decoded['code']?.toString() ?? '';
          if (codeStr == '1') return null;
          final msg = (decoded['message'] ?? decoded['msg'] ?? '')
              .toString()
              .trim();
          return msg.isNotEmpty ? msg : '切换验证方式失败';
        }
      } on FormatException {
        // 忽略非 JSON 响应，按状态码兜底
      }
      return res.statusCode >= 200 && res.statusCode < 300
          ? null
          : '切换验证方式失败 (HTTP ${res.statusCode})';
    }

    Future<ReAuthSendResult> sendDynamicCode(
      String activeType, {
      bool retried = false,
    }) async {
      final codeTypeName = authCodeTypeNameFor(activeType);
      if (codeTypeName == null) {
        return const ReAuthSendResult(
          ok: false,
          message: '当前验证方式无需发送动态码',
        );
      }
      final sendUri = Uri.parse(
        '$casBaseUrl/authserver/dynamicCode/getDynamicCodeByReauth.do',
      );
      final res = await _postAuthForm(
        httpClient,
        sendUri,
        {
          'userName': info.reAuthUserId,
          'authCodeTypeName': codeTypeName,
        },
        sessionCookies,
        refererUri: reAuthUri,
        context: '获取二次验证动态码',
      );
      try {
        final decoded = jsonDecode(res.body);
        if (decoded is Map) {
          final resCode = decoded['res']?.toString().trim() ?? '';
          final expired = decoded['errCode']?.toString() == '206302';
          DiagnosticLogService.instance.record(
            module: 'HznuAuth',
            operation: 'reAuthSend',
            requestUri: sendUri,
            statusCode: res.statusCode,
            retried: retried,
            message: 'expired=$expired, limited=${resCode == "code_time_fail"}, '
                'hasResult=${resCode.isNotEmpty}',
          );
          // 学校 utils.js 对 206302 会重载页面。仅在请求明确被拦截时重试，
          // 不重放网络超时、限流或已返回发送结果的请求。
          if (expired && resCode.isEmpty) {
            const failed = ReAuthSendResult(ok: false, message: expiredMessage);
            if (retried || preservedCastgc == null ||
                reAuthUri.origin != casBaseUrl) {
              return failed;
            }
            final refreshed = await fetchReAuthView(castgcOnly: true);
            if (refreshed.statusCode != HttpStatus.ok) return failed;
            final next = parseReAuthPage(
              refreshed.body,
              reAuthUri,
              fallbackUsername: username,
              fallbackService: info.service,
              fallbackSalt: fallbackSalt,
            );
            if (next.noneAuthType || next.reAuthType != activeType ||
                next.service != info.service) {
              return failed;
            }
            info = next;
            return await sendDynamicCode(activeType, retried: true);
          }
          final baseMsg = ['returnMessage', 'msg', 'message', 'errMsg']
              .map((key) => decoded[key])
              .whereType<String>()
              .map((text) => text.trim())
              .firstWhere((text) => text.isNotEmpty, orElse: () => '');
          final mobile = decoded['mobile']?.toString().trim() ?? '';
          final codeTime =
              int.tryParse(decoded['codeTime']?.toString() ?? '') ?? 60;
          if (resCode == 'success') {
            return ReAuthSendResult(
              ok: true,
              message: mobile.isNotEmpty ? '$baseMsg$mobile' : baseMsg,
              cooldownSeconds: codeTime > 0 ? codeTime : 60,
            );
          }
          if (resCode == 'wechat_success' || resCode == 'cpdaily_success') {
            return ReAuthSendResult(
              ok: true,
              message: baseMsg.isNotEmpty ? baseMsg : '验证码已发送，请查收',
              cooldownSeconds: 120,
            );
          }
          if (resCode == 'other_success') {
            return ReAuthSendResult(
              ok: true,
              message: baseMsg.isNotEmpty ? baseMsg : '验证码已发送，请查收',
              cooldownSeconds: codeTime > 0 ? codeTime : 60,
            );
          }
          if (resCode == 'code_time_fail') {
            return ReAuthSendResult(
              ok: false,
              message: baseMsg.isNotEmpty ? baseMsg : '请求过于频繁，请稍候再试',
              cooldownSeconds: codeTime > 0 ? codeTime : 30,
            );
          }
          return ReAuthSendResult(
            ok: false,
            message: baseMsg.isNotEmpty
                ? baseMsg
                : '认证中心未确认发送 (HTTP ${res.statusCode})，请取消后重新登录',
          );
        }
      } on FormatException {
        // 忽略非 JSON 响应
      }
      return ReAuthSendResult(
        ok: false,
        message: '发送验证码响应异常 (HTTP ${res.statusCode})',
      );
    }

    // 路径 A：仅设备信任确认（reAuthType == '19'）
    if (info.reAuthType == '19') {
      final noticeRes = await submitReAuth(
        reAuthType: '19',
        trustDevice: true,
      );
      if (noticeRes.ok) {
        return await finalizeAfterReAuth(
          noticeRes.directTicketUri,
          info.service,
        );
      }
    }

    // 路径 B：密码二次确认（默认 / 异地 ipAnomaly > 0 / reAuthType == 2 或 7）
    final isPasswordReAuth = info.ipAnomaly > 0 ||
        info.reAuthType == '2' ||
        info.reAuthType == '7' ||
        (info.reAuthType.isEmpty && !info.hasNoticeTrustBtn);
    if (isPasswordReAuth) {
      final salt = info.pwdEncryptSalt;
      final encPwd = (salt != null && salt.isNotEmpty)
          ? encryptPassword(password, salt)
          : password;
      final pwdRes = await submitReAuth(
        reAuthType: '2',
        encryptedPassword: encPwd,
        trustDevice: true,
      );
      if (pwdRes.ok) {
        return await finalizeAfterReAuth(
          pwdRes.directTicketUri,
          info.service,
        );
      }
      if (info.availableInteractiveMethods.isEmpty) {
        throw LoginException(
          '杭师大二次安全验证失败：${pwdRes.errorMessage ?? '请重试或在浏览器打开 authserver.hznu.edu.cn 登录'}',
        );
      }
    }

    // 路径 C：交互式动态码（手机短信/邮箱/企业微信/钉钉等）或 OTP 令牌
    String? initialInteractiveType =
        _interactiveReAuthMeta.containsKey(info.reAuthType)
            ? info.reAuthType
            : null;
    final methods = List<ReAuthMethodOption>.from(
      info.availableInteractiveMethods,
    );
    if (initialInteractiveType == null && methods.isNotEmpty) {
      final target = methods.first.type;
      final switchErr = await switchReAuthType(target);
      if (switchErr != null && switchErr.isNotEmpty) {
        throw LoginException('杭师大二次安全验证切换失败：$switchErr');
      }
      initialInteractiveType = target;
    }

    if (initialInteractiveType == null) {
      // 若页面包含 noticeTrustBtn 作为最后兜底，再尝试一次设备信任确认
      if (info.hasNoticeTrustBtn) {
        final noticeRes = await submitReAuth(
          reAuthType: '19',
          trustDevice: true,
        );
        if (noticeRes.ok) {
          return await finalizeAfterReAuth(
            noticeRes.directTicketUri,
            info.service,
          );
        }
      }
      throw LoginException(
        '杭师大统一认证要求二次安全验证（类型 ${info.reAuthType.isEmpty ? '未知' : info.reAuthType}），'
        '请先在手机浏览器打开 authserver.hznu.edu.cn 完成验证并信任设备后再试。',
      );
    }

    final HznuReAuthPromptHandler promptHandler =
        reAuthPromptOverride ?? ReAuthCodePortal.show;
    if (reAuthPromptOverride == null &&
        (GlobalStatus.isFirstScreenReq || navigatorKey.currentContext == null)) {
      throw LoginException(
        '杭师大统一认证触发了二次安全验证，请在应用内前往「设置」重新登录完成短信/动态码验证。',
      );
    }

    Uri? directTicketUri;
    final verified = await promptHandler(
      initialType: initialInteractiveType,
      methods: methods.isNotEmpty
          ? methods
          : [_methodOptionFor(initialInteractiveType)!],
      onSendCode: sendDynamicCode,
      onSwitchMethod: switchReAuthType,
      showTrustOption:
          info.isSleepAccount.isEmpty || info.isSleepAccount == '0',
      onSubmit: (activeType, code, trustDevice) async {
        final res = await submitReAuth(
          reAuthType: activeType,
          dynamicCode: activeType == '10' ? '' : code,
          otpCode: activeType == '10' ? code : '',
          trustDevice: trustDevice,
        );
        if (!res.ok) {
          return res.errorMessage ?? '验证码不正确，请重新输入';
        }
        directTicketUri = res.directTicketUri;
        return null;
      },
    );

    if (!verified) {
      throw LoginException('已取消二次安全验证，登录未完成。');
    }
    return await finalizeAfterReAuth(directTicketUri, info.service);
  }

  /// 执行认证握手
  static Future<Cookie?> _doLogin(
      HttpClient httpClient, String rawUsername, String rawPassword) async {
    final username = rawUsername.trim();
    // 对齐杭师大官网 utils.js（requireInput / toastRequireInput）首尾去空白逻辑，
    // 防止复制粘贴带入的尾随空格或换行被 AES 加密后导致服务端返回“用户名或密码有误”。
    final password = rawPassword.trim();
    if (username.isEmpty || password.isEmpty) {
      throw LoginException('请输入学号和密码。');
    }

    try {
      // 1. 预加载本设备已保存的信任 Cookie，再访问统一认证入口收集完整 session cookies
      final sessionCookies = await _loadTrustCookies(username);
      Uri currentUri = casServiceLoginUri;
      HttpClientResponse resp1;
      const maxRedirects = 10;
      var redirectCount = 0;
      while (true) {
        final req1 = await httpClient.getUrl(currentUri).timeout(
              const Duration(seconds: 8),
              onTimeout: () => throw requestTimeout('杭师大统一认证页面加载超时'),
            );
        req1.followRedirects = false;
        req1.headers.set(HttpHeaders.userAgentHeader, desktopUserAgent);
        req1.cookies.addAll(sessionCookies.values);
        resp1 = await req1.close().timeout(
              const Duration(seconds: 8),
              onTimeout: () => throw requestTimeout('杭师大统一认证入口响应超时'),
            );
        _mergeCookies(sessionCookies, resp1.cookies);
        final loc = resp1.headers.value(HttpHeaders.locationHeader);
        if (isHttpRedirectStatus(resp1.statusCode) &&
            loc != null &&
            redirectCount < maxRedirects) {
          final nextUri = currentUri.resolve(loc);
          if (isExternalTicketRedirect(nextUri)) {
            await resp1.drain<void>();
            final existingCastgc = sessionCookies['CASTGC'];
            if (existingCastgc != null && isActiveCookie(existingCastgc)) {
              _stashInitialTicket(existingCastgc, nextUri);
              return existingCastgc;
            }
          }
          if (isReAuthLoginUri(nextUri)) {
            await resp1.drain<void>();
            return await _completeReAuth(
              httpClient: httpClient,
              reAuthUri: nextUri,
              sessionCookies: sessionCookies,
              username: username,
              password: password,
              fallbackSalt: null,
              refererUri: currentUri,
            );
          }
          await resp1.drain<void>();
          redirectCount++;
          currentUri = nextUri;
          continue;
        }
        break;
      }

      final body1 = await readResponseBody(resp1, context: '杭师大统一认证页');

      // 2. 提取表单隐藏字段（优先从 #pwdFromId 提取，属性顺序无关）
      final initialExecution = extractHiddenInputValue(body1, 'execution');
      var currentSalt = extractPwdEncryptSalt(body1);
      var currentLt = extractHiddenInputValue(body1, 'lt') ?? '';

      DiagnosticLogService.instance.record(
        module: 'HznuAuth',
        operation: 'fetchLoginPage',
        requestUri: currentUri,
        statusCode: resp1.statusCode,
        message: 'hasExecution=${initialExecution != null}, '
            'saltLen=${currentSalt?.length ?? 0}, '
            'pwdLen=${password.length}, '
            'trimmedPwd=${password.length != rawPassword.length}, '
            'hasNonAscii=${password.codeUnits.any((c) => c > 127)}, '
            'cookieNames=${sessionCookies.keys.join(",")}',
      );

      if (initialExecution == null || initialExecution.isEmpty) {
        // 仅在存在真实有效的 CASTGC 时才认为已登录，绝不把 Max-Age=0 空 Cookie 误判为已登录
        final existingCastgc = sessionCookies['CASTGC'];
        if (existingCastgc != null && isActiveCookie(existingCastgc)) {
          return existingCastgc;
        }
        final pageError = extractErrorMessage(body1);
        if (pageError != null && pageError.isNotEmpty) {
          throw LoginException('杭师大统一认证页异常：$pageError');
        }
        throw LoginException(
            '未能获取杭师大统一认证登录令牌 (HTTP ${resp1.statusCode})，请稍后重试。');
      }
      var activeExecution = initialExecution;

      // 3. 检查账号激活状态与是否需要图形验证码
      final pageUsesEncryption = body1.contains('encrypt.js') ||
          body1.contains('encryptPassword') ||
          body1.contains('pwdEncryptSalt');
      if ((currentSalt == null || currentSalt.isEmpty) && pageUsesEncryption) {
        throw LoginException('未能提取杭师大密码加密盐值（认证页模板可能已更新），请反馈诊断日志。');
      }

      Future<String> promptCaptcha() async {
        if (GlobalStatus.isFirstScreenReq) {
          throw LoginException('触发了安全验证码保护，请在应用内手动重新登录并输入验证码。');
        }
        if (navigatorKey.currentContext == null) {
          throw LoginException('触发了安全验证码保护，请稍后重试并输入验证码。');
        }
        final initialBytes =
            await _fetchCaptcha(httpClient, sessionCookies, currentUri);
        final input = await ImageCodePortal.show(
          imageBytes: initialBytes,
          onRefresh: () async =>
              await _fetchCaptcha(httpClient, sessionCookies, currentUri),
        );
        if (input == null || input.trim().isEmpty) {
          throw LoginException('未填写验证码，登录已取消');
        }
        return input.trim();
      }

      String? captchaCode;
      final captchaState = await _checkNeedCaptcha(
          httpClient, username, sessionCookies, currentUri);
      if (captchaState.isNeedActive) {
        throw LoginException(
            '您的杭师大统一身份认证账号尚未激活，请先在手机浏览器打开 authserver.hznu.edu.cn 完成账号激活后再登录。');
      }
      if (captchaState.isNeed) {
        captchaCode = await promptCaptcha();
      }

      // 4. 提交登录表单（最多重试一次：用于处理双节点下 checkNeedCaptcha=false 但 POST 要求验证码的情况）
      for (var attempt = 0; attempt < 2; attempt++) {
        final String encryptedPassword =
            (currentSalt != null && currentSalt.isNotEmpty)
                ? encryptPassword(password, currentSalt)
                : password;

        final postReq = await httpClient.postUrl(currentUri).timeout(
              const Duration(seconds: 8),
              onTimeout: () => throw requestTimeout('提交杭师大认证超时'),
            );
        postReq.followRedirects = false;
        postReq.headers
          ..contentType = ContentType(
            'application',
            'x-www-form-urlencoded',
            charset: 'utf-8',
          )
          ..set(HttpHeaders.userAgentHeader, desktopUserAgent)
          ..set(HttpHeaders.refererHeader, currentUri.toString())
          ..set('Origin', casBaseUrl);
        postReq.cookies.addAll(sessionCookies.values);

        final postData = <String, String>{
          'username': username,
          'password': encryptedPassword,
          'captcha': captchaCode ?? '',
          '_eventId': 'submit',
          'cllt': 'userNameLogin',
          'dllt': 'generalLogin',
          'execution': activeExecution,
          'lt': currentLt,
        };

        final encodedBody = utf8.encode(_encodeFormData(postData));
        postReq.contentLength = encodedBody.length;
        postReq.add(encodedBody);

        final postResp = await postReq.close().timeout(
              const Duration(seconds: 8),
              onTimeout: () => throw requestTimeout('杭师大认证响应超时'),
            );

        // 5. 判断认证结果
        final redirectLocation =
            postResp.headers.value(HttpHeaders.locationHeader);
        final isRedirectStatus = isHttpRedirectStatus(postResp.statusCode);
        final now = DateTime.now();

        Cookie? validCastgc;
        for (final cookie in postResp.cookies) {
          if (cookie.name == 'CASTGC' && isActiveCookie(cookie, now: now)) {
            validCastgc = Cookie(cookie.name, cookie.value)..path = cookie.path;
          }
        }
        _mergeCookies(sessionCookies, postResp.cookies);
        if (validCastgc != null) {
          sessionCookies['CASTGC'] = validCastgc;
        }
        final postCookieDiag = postResp.cookies
            .map(
                (c) => '${c.name}(${isActiveCookie(c, now: now) ? "ok" : "del"})')
            .join(',');

        final redirectUri = (isRedirectStatus &&
                redirectLocation != null &&
                redirectLocation.isNotEmpty)
            ? currentUri.resolve(redirectLocation)
            : null;
        final isReAuthRedirect =
            redirectUri != null && isReAuthLoginUri(redirectUri);
        final hasTicketRedirect =
            redirectUri != null && isExternalTicketRedirect(redirectUri);

        DiagnosticLogService.instance.record(
          module: 'HznuAuth',
          operation: 'submitLogin',
          requestUri: currentUri,
          statusCode: postResp.statusCode,
          location: redirectLocation,
          message: 'attempt=$attempt, '
              'hasCastgc=${validCastgc != null}, '
              'isReAuthRedirect=$isReAuthRedirect, '
              'hasTicketRedirect=$hasTicketRedirect, '
              'needCaptcha=${captchaState.isNeed || captchaCode != null}, '
              'postCookies=$postCookieDiag',
        );

        // A0. 若服务端下发 CASTGC 的同时跳转至二次安全验证（reAuthLoginView.do），必须先完成二次验证再换票
        if (isReAuthRedirect) {
          await postResp.drain<void>();
          return await _completeReAuth(
            httpClient: httpClient,
            reAuthUri: redirectUri,
            sessionCookies: sessionCookies,
            username: username,
            password: password,
            fallbackSalt: currentSalt,
            refererUri: currentUri,
          );
        }

        // A. 优先返回有效 CASTGC，同时暂存一次性 ticket 回调 URI 供首次教务登录直接消费
        if (validCastgc != null) {
          await postResp.drain<void>();
          await _saveTrustCookies(username, sessionCookies);
          if (hasTicketRedirect) {
            _stashInitialTicket(validCastgc, redirectUri);
          }
          return validCastgc;
        }

        // B. 未下发 CASTGC 但 302 带有教务 ticket：安全存入一次性槽位，避免非法字符塞进 Cookie 值
        if (hasTicketRedirect) {
          await postResp.drain<void>();
          await _saveTrustCookies(username, sessionCookies);
          final marker = Cookie(
            'hznu_ticket',
            'pending_${DateTime.now().microsecondsSinceEpoch}',
          );
          _stashInitialTicket(marker, redirectUri);
          return marker;
        }

        // C. 若 302 跳转到非 ticket 页面（如强制修改弱密码、完善手机号/邮箱、其他安全拦截）
        if (redirectUri != null) {
          await postResp.drain<void>();
          final locLower = redirectLocation!.toLowerCase();
          if (locLower.contains('password') ||
              locLower.contains('improve') ||
              locLower.contains('perfect') ||
              locLower.contains('secondauth') ||
              locLower.contains('bind')) {
            throw LoginException(
                '杭师大统一身份认证要求先完善安全信息或修改弱密码，请先在手机浏览器打开 authserver.hznu.edu.cn 登录后再试。');
          }
          throw LoginException(
              '杭师大统一认证发生了未预期跳转 (${sanitizedRequestUri(redirectUri)})，请先在手机浏览器登录 authserver.hznu.edu.cn 检查账号状态。');
        }

        // D. 解析认证失败页面中的准确错误提示（遍历所有 showErrorTip，跳过空节点）
        final failBody = await readResponseBody(postResp, context: '杭师大认证结果');
        final actualError = extractErrorMessage(failBody);

        // 若首次提交前 checkNeedCaptcha 返回 false，但提交后服务端临时要求图形动态码，则弹窗补填重提一次
        final requiresPostCaptcha = attempt == 0 &&
            captchaCode == null &&
            actualError != null &&
            (actualError.contains('动态码') || actualError.contains('验证码'));
        if (requiresPostCaptcha) {
          final nextExecution =
              extractHiddenInputValue(failBody, 'execution') ?? activeExecution;
          final nextSalt = extractPwdEncryptSalt(failBody) ?? currentSalt;
          final nextLt = extractHiddenInputValue(failBody, 'lt') ?? currentLt;
          if (nextExecution.isNotEmpty) {
            activeExecution = nextExecution;
            currentSalt = nextSalt;
            currentLt = nextLt;
            captchaCode = await promptCaptcha();
            continue;
          }
        }

        if (actualError != null && actualError.isNotEmpty) {
          throw LoginException('杭师大统一认证失败：$actualError');
        }

        if (failBody.contains('密码错误') || failBody.contains('用户名或密码')) {
          throw LoginException('杭师大统一认证失败：用户名或密码错误。');
        }

        throw LoginException(
            '杭师大统一身份认证失败 (HTTP ${postResp.statusCode})：请核对学号或密码是否正确。');
      }

      throw LoginException('杭师大统一身份认证失败，请稍后重试。');
    } on SocketException {
      throw LoginException('无法访问杭师大统一认证中心，请检查手机网络连接。');
    } on LoginException {
      rethrow;
    } on Object catch (error, stackTrace) {
      DiagnosticLogService.instance.record(
        level: CelechronLogLevel.error,
        module: 'HznuAuth',
        operation: 'login',
        requestUri: casServiceLoginUri,
        error: error,
        stackTrace: stackTrace,
      );
      throw LoginException('杭师大认证异常：$error');
    }
  }
}
