import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'package:flutter/foundation.dart';

import 'package:celechron/database/database_helper.dart';
import 'package:celechron/model/grade.dart';
import 'package:celechron/model/session.dart';
import 'package:celechron/model/exams_dto.dart';
import 'package:celechron/utils/tuple.dart';
import 'package:celechron/utils/gpa_helper.dart';
import 'package:celechron/services/diagnostic_log_service.dart';
import '../zjuServices/exceptions.dart';
import '../zjuServices/response_utils.dart';
import 'hznu_auth.dart';

class _ScopedCookie {
  final String name;
  final String value;
  final String path;

  const _ScopedCookie({
    required this.name,
    required this.value,
    required this.path,
  });
}

/// 杭州师范大学正方 V9.0 教务系统（jwxt.hznu.edu.cn）客户端。
/// 管理教务会话（按路径隔离的 Cookie 容器）、课表拉取、成绩与考试查询及本地缓存容灾。
class HznuJwxt {
  /// 校内网与 aTrust 实测仅开放 HTTP 80 端口（443 端口超时）
  static const String jwxtBaseUrl = 'http://jwxt.hznu.edu.cn';

  /// 杭师大正方 V9.0 统一身份认证真实回调路径
  static const String _defaultSsoPath = '/sso/jznewsixlogin';

  Uri _activeBaseUri = Uri.parse(jwxtBaseUrl);
  final Map<String, _ScopedCookie> _cookies = {};
  bool _authenticated = false;
  bool _blockedByAtrust = false;
  DatabaseHelper? _db;
  Future<bool>? _loginFuture;
  int _sessionGeneration = 0;
  int timetableRawRowsForDiagnostics = 0;

  set db(DatabaseHelper? db) {
    _db = db;
  }

  bool get isBlockedByAtrust => _blockedByAtrust;

  bool get isLoggedIn =>
      _authenticated &&
      cookiesForUri(_buildUri('/jwglxt/')).any((c) => c.name == 'JSESSIONID');

  void logout() {
    _cookies.clear();
    _authenticated = false;
    _blockedByAtrust = false;
    _activeBaseUri = Uri.parse(jwxtBaseUrl);
  }

  /// 将上层传入的学年（如 `2024-2025` 或 `2024`）规范为正方教务 `xnm`（4 位起始年份）
  @visibleForTesting
  static String normalizeAcademicYear(String year) {
    final trimmed = year.trim();
    final match = RegExp(r'^(\d{4})').firstMatch(trimmed);
    return match?.group(1) ?? trimmed;
  }

  /// 将上层传入的学期（如 `1|秋`、`1|冬`、`1|秋冬`、`2|春`、`2|夏`、`2|春夏`、`3`、`12`）
  /// 规范为正方教务 `xqm` 代码（第 1 学期=`3`，第 2 学期=`12`，第 3/短学期=`16`）
  @visibleForTesting
  static String normalizeTermCode(String semester) {
    final trimmed = semester.trim();
    if (trimmed == '3' || trimmed == '12' || trimmed == '16') {
      return trimmed;
    }
    if (trimmed.startsWith('1') ||
        trimmed.contains('秋') ||
        trimmed.contains('冬')) {
      return '3';
    }
    if (trimmed.startsWith('2') ||
        trimmed.contains('春') ||
        trimmed.contains('夏')) {
      return '12';
    }
    if (trimmed.startsWith('3') || trimmed.contains('短')) {
      return '16';
    }
    return trimmed;
  }

  static String _normalizeCookiePath(String? rawPath, Uri requestUri) {
    var path = rawPath?.trim() ?? '';
    if (path.isEmpty) {
      final reqPath = requestUri.path;
      final lastSlash = reqPath.lastIndexOf('/');
      path = lastSlash > 0 ? reqPath.substring(0, lastSlash) : '/';
    }
    if (!path.startsWith('/')) {
      path = '/$path';
    }
    while (path.length > 1 && path.endsWith('/')) {
      path = path.substring(0, path.length - 1);
    }
    return path;
  }

  static bool _pathMatches(String cookiePath, String requestPath) {
    final normalizedReq = requestPath.isEmpty ? '/' : requestPath;
    if (cookiePath == '/') return true;
    return normalizedReq == cookiePath ||
        normalizedReq.startsWith('$cookiePath/');
  }

  void _mergeCookies(Iterable<Cookie> incoming, Uri requestUri) {
    final now = DateTime.now();
    for (final c in incoming) {
      final path = _normalizeCookiePath(c.path, requestUri);
      final key = '${c.name}@$path';
      if (HznuAuth.isActiveCookie(c, now: now)) {
        _cookies[key] = _ScopedCookie(
          name: c.name,
          value: c.value,
          path: path,
        );
      } else {
        _cookies.remove(key);
      }
    }
  }

  /// 按 RFC 6265 Path 规则为目标 URI 筛选 Cookie（同名 Cookie 优先最长路径匹配，
  /// 避免 `/sso` 的 `JSESSIONID` 覆盖或污染 `/jwglxt` 的真实会话 Cookie）。
  @visibleForTesting
  List<Cookie> cookiesForUri(Uri uri) {
    final matched = <String, _ScopedCookie>{};
    for (final entry in _cookies.values) {
      if (!_pathMatches(entry.path, uri.path)) continue;
      final existing = matched[entry.name];
      if (existing == null || entry.path.length >= existing.path.length) {
        matched[entry.name] = entry;
      }
    }
    return matched.values.map((c) => Cookie(c.name, c.value)).toList();
  }

  static bool _isAtrustGateway(Uri uri, {String? location, String? body}) {
    final hostLower = uri.host.toLowerCase();
    if (hostLower.contains('atrust.hznu.edu.cn')) return true;
    if (locationIndicatesAtrustGateway(location)) return true;
    if (body != null && bodyIndicatesAtrustGateway(body)) return true;
    return false;
  }

  /// 提取正方 SSO 落地页中的前端 JS/Meta 重定向地址（部分 `/sso/jznewsixlogin` 会用
  /// 200 HTML + `window.location.href` 或 `meta refresh` 跳转到 `/jwglxt/...`）。
  @visibleForTesting
  static String? extractClientRedirect(String html) {
    if (html.length > 4096) return null;
    final lower = html.toLowerCase();
    if (lower.contains('</form>') ||
        lower.contains('<nav') ||
        lower.contains('<iframe') ||
        lower.contains('class="navbar') ||
        lower.contains("class='navbar")) {
      return null;
    }

    final metaMatch = RegExp(
      r'''<meta\b[^>]*http-equiv=["']?refresh["']?[^>]*content=["'][^"']*url\s*=\s*([^"'\s>]+)''',
      caseSensitive: false,
    ).firstMatch(html);
    if (metaMatch != null && metaMatch.group(1)!.trim().isNotEmpty) {
      return metaMatch.group(1)!.trim();
    }

    final jsMatch = RegExp(
      r'''(?:window|top|self)?\.?location(?:\.href)?\s*=\s*["']([^"']+)["']|location\.replace\(\s*["']([^"']+)["']\s*\)''',
      caseSensitive: false,
    ).firstMatch(html);
    final candidate = (jsMatch?.group(1) ?? jsMatch?.group(2) ?? '').trim();
    if (candidate.isNotEmpty &&
        (candidate.contains('/jwglxt/') ||
            candidate.contains('jwxt.hznu.edu.cn') ||
            candidate.contains('/sso/'))) {
      return candidate;
    }
    return null;
  }

  /// 判断落地页是否仍是未登录的教务登录页（防止 Tomcat 为 404/login_slogin 下发的
  /// 未认证 `JSESSIONID` 被误判为已登录）。
  @visibleForTesting
  static bool looksLikeUnauthenticatedJwxtPage(Uri uri, String body) {
    final pathLower = uri.path.toLowerCase();
    if (pathLower.contains('login_slogin') ||
        pathLower.contains('/authserver/login') ||
        HznuAuth.isReAuthLoginUri(uri)) {
      return true;
    }
    final normalized = body.toLowerCase();
    final hasLoginFormInputs = (normalized.contains('name="yhm"') ||
            normalized.contains("name='yhm'") ||
            normalized.contains('id="yhm"')) &&
        (normalized.contains('name="mm"') ||
            normalized.contains("name='mm'") ||
            normalized.contains('id="mm"'));
    if (hasLoginFormInputs) {
      return true;
    }
    if (pathLower.contains('index_initmenu')) {
      return false;
    }
    if (normalized.contains('采用统一身份认证登录') ||
        normalized.contains('统一身份认证登录')) {
      return true;
    }
    if (normalized.contains('authserver.hznu.edu.cn') &&
        normalized.contains('pwdencryptsalt')) {
      return true;
    }
    return false;
  }

  /// 从正方登录页 HTML 中提取真实的「统一身份认证」入口 `service` 地址（兜底自适配）
  @visibleForTesting
  static Uri? extractSsoServiceFromLoginPage(String html) {
    final match = RegExp(
      r'''authserver\.hznu\.edu\.cn/authserver/login\?[^"'\s<>]*service=([^"'\s&<>]+)''',
      caseSensitive: false,
    ).firstMatch(html);
    if (match == null) return null;
    final rawService = Uri.decodeComponent(match.group(1)!).trim();
    final parsed = Uri.tryParse(rawService);
    if (parsed == null || !parsed.hasScheme || parsed.host.isEmpty) {
      return null;
    }
    return parsed;
  }

  Future<bool> login(
    HttpClient httpClient,
    Cookie? ssoCookie, {
    String? username,
  }) async {
    if (ssoCookie == null) {
      throw AuthenticationExpiredException("杭师大教务：统一身份认证凭据为空");
    }
    final pending = _loginFuture;
    if (pending != null) return await pending;

    final loginTask = _doLogin(httpClient, ssoCookie, username: username);
    _loginFuture = loginTask;
    try {
      return await loginTask;
    } finally {
      if (identical(_loginFuture, loginTask)) _loginFuture = null;
    }
  }

  Future<({Uri finalUri, int statusCode, String body})> _followChain(
    HttpClient httpClient,
    Uri startUri,
    Cookie ssoCookie, {
    required String operation,
    int maxRedirects = 12,
  }) async {
    Uri currentUri = startUri;
    var lastStatus = 0;
    var lastBody = '';

    for (var hop = 0; hop <= maxRedirects; hop++) {
      if (_isAtrustGateway(currentUri)) {
        _blockedByAtrust = true;
        throw AtrustGatewayException(atrustGatewayUserMessage);
      }
      if (HznuAuth.isReAuthLoginUri(currentUri)) {
        throw AuthenticationExpiredException(
          '杭师大教务单点登录需要二次安全验证，请前往「设置」重新登录完成验证',
        );
      }

      final req = await httpClient.getUrl(currentUri).timeout(
            const Duration(seconds: 10),
            onTimeout: () => throw requestTimeout('杭师大教务 SSO 登录超时'),
          );
      req.followRedirects = false;
      req.headers.set(HttpHeaders.userAgentHeader, HznuAuth.desktopUserAgent);
      if (currentUri.host == 'authserver.hznu.edu.cn' &&
          ssoCookie.name == 'CASTGC' &&
          HznuAuth.isActiveCookie(ssoCookie)) {
        req.cookies.add(Cookie(ssoCookie.name, ssoCookie.value));
      } else {
        req.cookies.addAll(cookiesForUri(currentUri));
      }

      final resp = await req.close().timeout(
            const Duration(seconds: 10),
            onTimeout: () => throw requestTimeout('杭师大教务 SSO 响应超时'),
          );
      lastStatus = resp.statusCode;

      if (currentUri.host.contains('jwxt.hznu.edu.cn')) {
        _mergeCookies(resp.cookies, currentUri);
        _activeBaseUri = Uri(
          scheme: currentUri.scheme,
          host: currentUri.host,
          port: currentUri.hasPort ? currentUri.port : null,
        );
      }

      final location = resp.headers.value(HttpHeaders.locationHeader);
      DiagnosticLogService.instance.record(
        module: 'HznuJwxt',
        operation: operation,
        requestUri: currentUri,
        statusCode: resp.statusCode,
        location: location,
        message: 'hop=$hop, cookies=${_cookies.keys.join(",")}',
      );

      if (_isAtrustGateway(currentUri, location: location)) {
        await resp.drain<void>();
        _blockedByAtrust = true;
        throw AtrustGatewayException(atrustGatewayUserMessage);
      }

      if (isHttpRedirectStatus(resp.statusCode) &&
          location != null &&
          location.isNotEmpty &&
          hop < maxRedirects) {
        await resp.drain<void>();
        final nextUri = currentUri.resolve(location);
        // 避免重定向回认证页死循环
        if (nextUri.host == 'authserver.hznu.edu.cn' &&
            nextUri.path.contains('/authserver/login') &&
            hop > 0) {
          throw AuthenticationExpiredException('杭师大教务单点登录未通过：统一认证凭据已失效');
        }
        currentUri = nextUri;
        continue;
      }

      lastBody = await readResponseBody(resp, context: '杭师大教务 SSO');
      if (_isAtrustGateway(currentUri, body: lastBody)) {
        _blockedByAtrust = true;
        throw AtrustGatewayException(atrustGatewayUserMessage);
      }

      // 部分正方 SSO 回调返回 200 HTML + JS/Meta 跳转，自动跟随一次
      if (resp.statusCode >= 200 &&
          resp.statusCode < 300 &&
          hop < maxRedirects) {
        final clientRedirect = extractClientRedirect(lastBody);
        if (clientRedirect != null) {
          final nextUri = currentUri.resolve(clientRedirect);
          if (nextUri != currentUri) {
            currentUri = nextUri;
            continue;
          }
        }
      }
      break;
    }

    return (finalUri: currentUri, statusCode: lastStatus, body: lastBody);
  }

  Future<bool> _doLogin(
    HttpClient httpClient,
    Cookie ssoCookie, {
    String? username,
  }) async {
    _cookies.clear();
    _authenticated = false;
    _blockedByAtrust = false;
    _activeBaseUri = Uri.parse(jwxtBaseUrl);

    // 1. 取得本次教务 SSO 的一次性 ticket 回调 URI
    Uri? ssoLoginUri = HznuAuth.takeInitialTicketUrl(ssoCookie);
    if (ssoLoginUri == null) {
      if (ssoCookie.name == 'CASTGC' && HznuAuth.isActiveCookie(ssoCookie)) {
        ssoLoginUri = await HznuAuth.getServiceCallback(
          httpClient,
          ssoCookie,
          Uri.parse('$jwxtBaseUrl$_defaultSsoPath'),
          context: '杭师大教务 SSO 换票',
          username: username,
        );
      } else if (ssoCookie.name == 'hznu_ticket' &&
          ssoCookie.value.startsWith('http')) {
        ssoLoginUri = Uri.parse(ssoCookie.value);
      } else {
        throw AuthenticationExpiredException('杭师大教务：统一身份认证凭据已失效，请重新登录');
      }
    }

    // 2. 手动跟随完整 302/301/303/307 及前端重定向链，收集按 Path 隔离的教务 Cookie
    var result = await _followChain(
      httpClient,
      ssoLoginUri,
      ssoCookie,
      operation: 'ssoHop',
    );

    if (result.statusCode >= 400) {
      throw ExceptionWithMessage(
        '杭师大教务单点登录失败 (HTTP ${result.statusCode})',
        details: '落地地址：${sanitizedRequestUri(result.finalUri)}；'
            '响应摘要：${responseSummary(result.body)}',
      );
    }

    if (looksLikeUnauthenticatedJwxtPage(result.finalUri, result.body)) {
      // 如果服务端未来改了 SSO 回调路径，从教务登录页提取真实 service 地址并用 CASTGC 再换票一次
      final discoveredService = extractSsoServiceFromLoginPage(result.body);
      final defaultService = Uri.parse('$jwxtBaseUrl$_defaultSsoPath');
      if (discoveredService != null &&
          discoveredService != defaultService &&
          ssoCookie.name == 'CASTGC' &&
          HznuAuth.isActiveCookie(ssoCookie)) {
        final retryCallback = await HznuAuth.getServiceCallback(
          httpClient,
          ssoCookie,
          discoveredService,
          context: '杭师大教务自动发现 SSO 换票',
          username: username,
        );
        result = await _followChain(
          httpClient,
          retryCallback,
          ssoCookie,
          operation: 'ssoRetryHop',
        );
      }
    }

    if (result.statusCode >= 400 ||
        looksLikeUnauthenticatedJwxtPage(result.finalUri, result.body)) {
      throw AuthenticationExpiredException(
        '杭师大教务单点登录未建立有效会话，页面仍停留在未登录状态',
        details: '落地地址：${sanitizedRequestUri(result.finalUri)}；'
            'HTTP ${result.statusCode}；响应摘要：${responseSummary(result.body)}',
      );
    }

    // 3. 若最终停留在 `/sso/...` 或尚未拿到 `/jwglxt/` 作用域的 JSESSIONID，主动探测教务主页
    final hasJwglxtSession = cookiesForUri(_buildUri('/jwglxt/'))
        .any((c) => c.name == 'JSESSIONID');
    if (!hasJwglxtSession || !result.finalUri.path.contains('/jwglxt/')) {
      final menuCheck = await _followChain(
        httpClient,
        _buildUri('/jwglxt/xtgl/index_initMenu.html'),
        ssoCookie,
        operation: 'verifyMenu',
        maxRedirects: 6,
      );
      if (menuCheck.statusCode >= 400 ||
          looksLikeUnauthenticatedJwxtPage(menuCheck.finalUri, menuCheck.body)) {
        throw AuthenticationExpiredException(
          '杭师大教务会话校验失败，未能进入教务主页',
          details: '落地地址：${sanitizedRequestUri(menuCheck.finalUri)}；'
              'HTTP ${menuCheck.statusCode}',
        );
      }
    }

    final finalCookies = cookiesForUri(_buildUri('/jwglxt/'));
    if (!finalCookies.any((c) => c.name == 'JSESSIONID')) {
      throw ExceptionWithMessage("杭师大教务登录未能获取 JSESSIONID 会话凭据");
    }

    _authenticated = true;
    _sessionGeneration++;
    DiagnosticLogService.instance.record(
      module: 'HznuJwxt',
      operation: 'login',
      requestUri: _activeBaseUri,
      message: '杭师大教务会话建立成功 (gen=$_sessionGeneration, '
          'cookies=${_cookies.keys.join(",")})',
    );
    return true;
  }

  Uri _buildUri(String pathAndQuery) => _activeBaseUri.resolve(pathAndQuery);

  /// 封装教务请求并附加按 Path 匹配的 Cookies 与标准请求头
  Future<HttpClientRequest> _openRequest(
    HttpClient httpClient,
    String method,
    Uri uri, {
    Map<String, String>? formBody,
  }) async {
    final HttpClientRequest request = method == 'POST'
        ? await httpClient.postUrl(uri)
        : await httpClient.getUrl(uri);
    request.followRedirects = false;
    request.cookies.addAll(cookiesForUri(uri));
    request.headers
      ..set(
        HttpHeaders.refererHeader,
        _buildUri('/jwglxt/xtgl/index_initMenu.html').toString(),
      )
      ..set('Connection', 'close')
      ..set(HttpHeaders.userAgentHeader, HznuAuth.desktopUserAgent)
      ..set('Accept', 'application/json, text/javascript, */*; q=0.01')
      ..set('X-Requested-With', 'XMLHttpRequest');

    if (formBody != null) {
      request.headers.contentType =
          ContentType('application', 'x-www-form-urlencoded', charset: 'utf-8');
      final encoded = utf8.encode(
        formBody.entries
            .map((e) =>
                '${Uri.encodeQueryComponent(e.key)}=${Uri.encodeQueryComponent(e.value)}')
            .join('&'),
      );
      request.contentLength = encoded.length;
      request.add(encoded);
    }
    return request;
  }

  /// 依次尝试正方教务主路径与兼容备用路径（遇到 404/405 时自动切换，不误吞登录失效或网络错）
  Future<({Uri uri, String body})> _postJsonWithFallback(
    HttpClient httpClient,
    List<String> paths, {
    required String context,
    required Map<String, String> formBody,
    required String timeoutMessage,
  }) async {
    if (_blockedByAtrust) {
      throw AtrustGatewayException(atrustGatewayUserMessage);
    }
    for (var i = 0; i < paths.length; i++) {
      final uri = _buildUri(paths[i]);
      final request = await _openRequest(
        httpClient,
        'POST',
        uri,
        formBody: formBody,
      );
      final response = await request.close().timeout(
            const Duration(seconds: 10),
            onTimeout: () => throw requestTimeout(timeoutMessage),
          );
      final location = response.headers.value(HttpHeaders.locationHeader);
      if (locationIndicatesAtrustGateway(location)) {
        await response.drain<void>();
        _blockedByAtrust = true;
        throw AtrustGatewayException(atrustGatewayUserMessage);
      }
      if ((response.statusCode == HttpStatus.notFound ||
              response.statusCode == HttpStatus.methodNotAllowed) &&
          i + 1 < paths.length) {
        await response.drain<void>();
        continue;
      }
      final body = await readResponseText(
        response,
        context: context,
        expectJson: true,
        requestUri: uri,
      );
      return (uri: uri, body: body);
    }
    throw ExceptionWithMessage('$context：接口路径不可用');
  }

  /// 获取课表（带 Tuple 返回值与容灾读取）
  Future<Tuple<Exception?, Iterable<Session>>> getTimetable(
    HttpClient httpClient,
    String year,
    String semester,
  ) async {
    final xnm = normalizeAcademicYear(year);
    final xqm = normalizeTermCode(semester);
    final cacheKey = 'hznu_timetable_${xnm}_$xqm';
    const paths = [
      '/jwglxt/kbcx/xskbcx_cxXsKb.html?gnmkdm=N2151',
      '/jwglxt/kbcx/xskbcx_cxXsgrkb.html?gnmkdm=N2151',
      '/jwglxt/kbcx/xskbcx_cxXsKb.html',
    ];
    final primaryUri = _buildUri(paths.first);

    try {
      final result = await _postJsonWithFallback(
        httpClient,
        paths,
        context: '杭师大课表查询',
        timeoutMessage: '杭师大课表获取超时',
        formBody: {'xnm': xnm, 'xqm': xqm, 'kzlx': 'ck'},
      );
      final body = result.body;
      final jsonMap = decodeJsonMap(body, context: '杭师大课表响应');

      final kbList = jsonMap['kbList'] as List<dynamic>? ?? [];
      timetableRawRowsForDiagnostics += kbList.length;

      final sessions = <Session>[];
      for (final item in kbList) {
        if (item is Map<String, dynamic>) {
          try {
            sessions.add(
                Session.fromZhengfang(item, requestedSeason: semester));
          } catch (e) {
            if (kDebugMode) {
              debugPrint('解析单门课程异常: $e');
            }
          }
        }
      }

      if (sessions.isNotEmpty) {
        _writeCache(cacheKey, body);
      }
      return Tuple(null, sessions);
    } on Object catch (error, stackTrace) {
      if (error is AtrustGatewayException) {
        _blockedByAtrust = true;
      }
      final cached = _db?.getCachedWebPage(cacheKey);
      if (cached != null && cached.isNotEmpty) {
        try {
          final jsonMap = decodeJsonMap(cached, context: '课表缓存');
          final kbList = jsonMap['kbList'] as List<dynamic>? ?? [];
          final cachedSessions = kbList
              .whereType<Map<String, dynamic>>()
              .map((e) => Session.fromZhengfang(e, requestedSeason: semester))
              .toList();
          return Tuple(
            CachedDataException('杭师大课表实时获取失败，已回退至本地缓存',
                originalError: error, stackTrace: stackTrace),
            cachedSessions,
          );
        } catch (_) {}
      }
      return Tuple(
        exceptionFrom(error,
            context: '杭师大课表', requestUri: primaryUri, stackTrace: stackTrace),
        const <Session>[],
      );
    }
  }

  /// 获取成绩单
  Future<Tuple<Exception?, Iterable<Grade>>> getTranscript(
      HttpClient httpClient) async {
    const cacheKey = 'hznu_transcript_cache';
    const paths = [
      '/jwglxt/cjcx/cjcx_cxDgXscj.html?doType=query&gnmkdm=N305005',
      '/jwglxt/cxdy/xscjcx_cxXscjIndex.html?doType=query&gnmkdm=N305005',
      '/jwglxt/cxdy/xscjcx_cxXscjIndex.html?doType=query&queryModel.showCount=5000',
    ];
    final primaryUri = _buildUri(paths.first);

    try {
      final result = await _postJsonWithFallback(
        httpClient,
        paths,
        context: '杭师大成绩查询',
        timeoutMessage: '杭师大成绩查询超时',
        formBody: {
          'xnm': '',
          'xqm': '',
          'queryModel.showCount': '5000',
          'queryModel.currentPage': '1',
          'queryModel.sortName': '',
          'queryModel.sortOrder': 'asc',
        },
      );
      final body = result.body;
      final jsonMap = decodeJsonMap(body, context: '杭师大成绩响应');
      final items = jsonMap['items'] as List<dynamic>? ?? [];

      final grades = <Grade>[];
      for (final item in items) {
        if (item is Map<String, dynamic>) {
          try {
            grades.add(Grade.fromZhengfang(item));
          } catch (e) {
            if (kDebugMode) {
              debugPrint('解析单条成绩异常: $e');
            }
          }
        }
      }

      if (grades.isNotEmpty) {
        _writeCache(cacheKey, body);
      }
      return Tuple(null, grades);
    } on Object catch (error, stackTrace) {
      if (error is AtrustGatewayException) {
        _blockedByAtrust = true;
      }
      final cached = _db?.getCachedWebPage(cacheKey);
      if (cached != null && cached.isNotEmpty) {
        try {
          final jsonMap = decodeJsonMap(cached, context: '成绩缓存');
          final items = jsonMap['items'] as List<dynamic>? ?? [];
          final cachedGrades = items
              .whereType<Map<String, dynamic>>()
              .map((e) => Grade.fromZhengfang(e))
              .toList();
          return Tuple(
            CachedDataException('杭师大成绩获取失败，已使用本地缓存',
                originalError: error, stackTrace: stackTrace),
            cachedGrades,
          );
        } catch (_) {}
      }
      return Tuple(
        exceptionFrom(error,
            context: '杭师大成绩', requestUri: primaryUri, stackTrace: stackTrace),
        const <Grade>[],
      );
    }
  }

  /// 获取主修成绩
  Future<Tuple<Exception?, Tuple<List<double>, String>>> getMajorGrade(
      HttpClient httpClient) async {
    const cacheKey = 'hznu_major_grade_cache';
    const paths = [
      '/jwglxt/zycjtj/xszgkc_cxXsZgkcIndex.html?doType=query&gnmkdm=N105515',
      '/jwglxt/zycjtj/xszgkc_cxXsZgkcIndex.html?doType=query&queryModel.showCount=5000',
    ];
    final primaryUri = _buildUri(paths.first);

    try {
      final result = await _postJsonWithFallback(
        httpClient,
        paths,
        context: '杭师大主修成绩',
        timeoutMessage: '杭师大主修成绩超时',
        formBody: {
          'xnm': '',
          'xqm': '',
          'queryModel.showCount': '5000',
          'queryModel.currentPage': '1',
          'queryModel.sortName': '',
          'queryModel.sortOrder': 'asc',
        },
      );
      final body = result.body;
      final jsonMap = decodeJsonMap(body, context: '杭师大主修成绩响应');
      final items = jsonMap['items'] as List<dynamic>? ?? [];

      final grades = <Grade>[];
      for (final item in items) {
        if (item is Map<String, dynamic>) {
          try {
            grades.add(Grade.fromZhengfang(item, forceMajor: true));
          } catch (_) {}
        }
      }

      final majorGpa = GpaHelper.calculateGpa(grades);
      _writeCache(cacheKey, body);
      return Tuple(null, Tuple([majorGpa.item1[0], majorGpa.item2], body));
    } on Object catch (error, stackTrace) {
      if (error is AtrustGatewayException) {
        _blockedByAtrust = true;
      }
      final cached = _db?.getCachedWebPage(cacheKey);
      if (cached != null && cached.isNotEmpty) {
        try {
          final jsonMap = decodeJsonMap(cached, context: '主修成绩缓存');
          final items = jsonMap['items'] as List<dynamic>? ?? [];
          final grades = items
              .whereType<Map<String, dynamic>>()
              .map((e) => Grade.fromZhengfang(e, forceMajor: true))
              .toList();
          final majorGpa = GpaHelper.calculateGpa(grades);
          return Tuple(
            CachedDataException('杭师大主修成绩使用本地缓存',
                originalError: error, stackTrace: stackTrace),
            Tuple([majorGpa.item1[0], majorGpa.item2], cached),
          );
        } catch (_) {}
      }
      return Tuple(
        exceptionFrom(error,
            context: '杭师大主修成绩', requestUri: primaryUri, stackTrace: stackTrace),
        Tuple([0.0, 0.0], '{}'),
      );
    }
  }

  /// 获取考试日程
  Future<Tuple<Exception?, Iterable<ExamDto>>> getExamsDto(
      HttpClient httpClient) async {
    const paths = [
      '/jwglxt/kwgl/kscx_cxXsksxxIndex.html?doType=query&gnmkdm=N358105',
      '/jwglxt/xskscx/kscx_cxXsgrksIndex.html?doType=query&gnmkdm=N358105',
      '/jwglxt/xskscx/kscx_cxXsgrksIndex.html?doType=query&queryModel.showCount=5000',
    ];
    final primaryUri = _buildUri(paths.first);

    try {
      final result = await _postJsonWithFallback(
        httpClient,
        paths,
        context: '杭师大考试查询',
        timeoutMessage: '杭师大考试查询超时',
        formBody: {
          'xnm': '',
          'xqm': '',
          'queryModel.showCount': '5000',
          'queryModel.currentPage': '1',
          'queryModel.sortName': '',
          'queryModel.sortOrder': 'asc',
        },
      );
      final jsonMap = decodeJsonMap(result.body, context: '杭师大考试响应');
      final items = jsonMap['items'] as List<dynamic>? ?? [];

      final examList = <ExamDto>[];
      for (final item in items) {
        if (item is Map<String, dynamic>) {
          try {
            examList.add(ExamDto.fromZhengfang(item));
          } catch (e) {
            if (kDebugMode) {
              debugPrint('解析单场考试异常: $e');
            }
          }
        }
      }
      return Tuple(null, examList);
    } on Object catch (error, stackTrace) {
      if (error is AtrustGatewayException) {
        _blockedByAtrust = true;
      }
      return Tuple(
        exceptionFrom(error,
            context: '杭师大考试', requestUri: primaryUri, stackTrace: stackTrace),
        const <ExamDto>[],
      );
    }
  }

  void _writeCache(String cacheKey, String value) {
    unawaited(Future.wait([
      _db?.setCachedWebPage(cacheKey, value) ?? Future<void>.value(),
      _db?.setCachedWebPage(
            '${cacheKey}_timestamp',
            DateTime.now().toUtc().toIso8601String(),
          ) ??
          Future<void>.value(),
    ]));
  }
}
