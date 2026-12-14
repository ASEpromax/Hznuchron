import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'package:flutter/foundation.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:encrypt/encrypt.dart' as enc;
import 'package:celechron/services/diagnostic_log_service.dart';
import 'package:celechron/design/captcha_input.dart';
import 'package:celechron/utils/global.dart';
import '../zjuServices/exceptions.dart';
import '../zjuServices/response_utils.dart';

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

  /// 将响应头中的 Set-Cookie 安全合并到会话 Cookie 容器（自动清理 Max-Age=0 / 空值删除项）
  static void _mergeCookies(
      Map<String, Cookie> jar, Iterable<Cookie> incoming) {
    final now = DateTime.now();
    for (final c in incoming) {
      if (isActiveCookie(c, now: now)) {
        jar[c.name] = Cookie(c.name, c.value);
      } else {
        jar.remove(c.name);
      }
    }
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
  }) async {
    final uri = buildServiceLoginUri(service);
    final req = await httpClient.getUrl(uri).timeout(
          const Duration(seconds: 8),
          onTimeout: () => throw requestTimeout('$context超时'),
        );
    req.followRedirects = false;
    req.headers.set(HttpHeaders.userAgentHeader, desktopUserAgent);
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
      if (callback.queryParameters['ticket']?.isNotEmpty == true ||
          location.contains('ticket=')) {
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
      // 1. 访问统一认证入口，手动跟随重定向以收集完整有效 session cookies
      final sessionCookies = <String, Cookie>{};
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
          await resp1.drain<void>();
          redirectCount++;
          currentUri = currentUri.resolve(loc);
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
            validCastgc = Cookie(cookie.name, cookie.value);
          }
        }
        _mergeCookies(sessionCookies, postResp.cookies);

        final hasTicketRedirect = isRedirectStatus &&
            redirectLocation != null &&
            (redirectLocation.contains('ticket=') ||
                redirectLocation.contains('jznewsixlogin') ||
                redirectLocation.contains('login_sso'));

        DiagnosticLogService.instance.record(
          module: 'HznuAuth',
          operation: 'submitLogin',
          requestUri: currentUri,
          statusCode: postResp.statusCode,
          location: redirectLocation,
          message: 'attempt=$attempt, '
              'hasCastgc=${validCastgc != null}, '
              'hasTicketRedirect=$hasTicketRedirect, '
              'needCaptcha=${captchaState.isNeed || captchaCode != null}',
        );

        // A. 优先返回有效 CASTGC，同时暂存一次性 ticket 回调 URI 供首次教务登录直接消费
        if (validCastgc != null) {
          await postResp.drain<void>();
          if (hasTicketRedirect && redirectLocation != null) {
            final ticketUri = currentUri.resolve(redirectLocation);
            if (_initialTicketUris.length >= 16) {
              _initialTicketUris.clear();
            }
            _initialTicketUris['${validCastgc.name}:${validCastgc.value}'] =
                ticketUri;
          }
          return validCastgc;
        }

        // B. 未下发 CASTGC 但 302 带有教务 ticket：安全存入一次性槽位，避免非法字符塞进 Cookie 值
        if (hasTicketRedirect && redirectLocation != null) {
          await postResp.drain<void>();
          final ticketUri = currentUri.resolve(redirectLocation);
          final marker = Cookie(
            'hznu_ticket',
            'pending_${DateTime.now().microsecondsSinceEpoch}',
          );
          if (_initialTicketUris.length >= 16) {
            _initialTicketUris.clear();
          }
          _initialTicketUris['${marker.name}:${marker.value}'] = ticketUri;
          return marker;
        }

        // C. 若 302 跳转到非 ticket 页面（如强制修改弱密码、完善手机号/邮箱、二次验证）
        if (isRedirectStatus && redirectLocation != null) {
          await postResp.drain<void>();
          final locLower = redirectLocation.toLowerCase();
          if (locLower.contains('password') ||
              locLower.contains('improve') ||
              locLower.contains('perfect') ||
              locLower.contains('secondauth') ||
              locLower.contains('bind')) {
            throw LoginException(
                '杭师大统一身份认证要求先完善安全信息或修改弱密码，请先在手机浏览器打开 authserver.hznu.edu.cn 登录后再试。');
          }
          throw LoginException(
              '杭师大统一认证发生了未预期跳转 (${sanitizedRequestUri(currentUri.resolve(redirectLocation))})，请先在手机浏览器登录 authserver.hznu.edu.cn 检查账号状态。');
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
