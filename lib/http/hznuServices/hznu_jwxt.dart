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

/// 杭州师范大学正方教务系统（jwxt.hznu.edu.cn）客户端。
/// 管理教务会话（JSESSIONID）、课表拉取、成绩与考试查询及本地缓存容灾。
class HznuJwxt {
  static const String jwxtBaseUrl = 'https://jwxt.hznu.edu.cn';
  static const String _defaultSsoPath = '/jwglxt/xtgl/login_sso.html';

  Uri _activeBaseUri = Uri.parse(jwxtBaseUrl);
  final Map<String, Cookie> _cookies = {};
  DatabaseHelper? _db;
  Future<bool>? _loginFuture;
  int _sessionGeneration = 0;
  int timetableRawRowsForDiagnostics = 0;

  set db(DatabaseHelper? db) {
    _db = db;
  }

  bool get isLoggedIn => _cookies.containsKey('JSESSIONID');

  void logout() {
    _cookies.clear();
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

  static void _mergeCookies(
      Map<String, Cookie> jar, Iterable<Cookie> incoming) {
    final now = DateTime.now();
    for (final c in incoming) {
      if (HznuAuth.isActiveCookie(c, now: now)) {
        jar[c.name] = Cookie(c.name, c.value);
      } else {
        jar.remove(c.name);
      }
    }
  }

  static bool _isAtrustGateway(Uri uri, {String? location, String? body}) {
    final hostLower = uri.host.toLowerCase();
    if (hostLower.contains('atrust.hznu.edu.cn')) return true;
    if (location != null && location.toLowerCase().contains('atrust.hznu.edu.cn')) {
      return true;
    }
    if (body != null && body.contains('<title>aTrust')) return true;
    return false;
  }

  Future<bool> login(HttpClient httpClient, Cookie? ssoCookie) async {
    if (ssoCookie == null) {
      throw AuthenticationExpiredException("杭师大教务：统一身份认证凭据为空");
    }
    final pending = _loginFuture;
    if (pending != null) return await pending;

    final loginTask = _doLogin(httpClient, ssoCookie);
    _loginFuture = loginTask;
    try {
      return await loginTask;
    } finally {
      if (identical(_loginFuture, loginTask)) _loginFuture = null;
    }
  }

  Future<bool> _doLogin(HttpClient httpClient, Cookie ssoCookie) async {
    _cookies.clear();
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
        );
      } else if (ssoCookie.name == 'hznu_ticket' &&
          ssoCookie.value.startsWith('http')) {
        ssoLoginUri = Uri.parse(ssoCookie.value);
      } else {
        throw AuthenticationExpiredException('杭师大教务：统一身份认证凭据已失效，请重新登录');
      }
    }

    // 2. 手动跟随完整 302/301/303/307 重定向链，收集教务会话 Cookie，并识别 aTrust 校外网关
    Uri currentUri = ssoLoginUri;
    const maxRedirects = 10;
    for (var hop = 0; hop <= maxRedirects; hop++) {
      if (_isAtrustGateway(currentUri)) {
        throw ExceptionWithMessage(
          '当前处于校外网络，杭师大教务系统受 aTrust 零信任网关保护。请连接校园网 Wi-Fi 或开启杭师大 VPN 后再刷新课表与成绩。',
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
        req.cookies.addAll(_cookies.values);
      }

      final resp = await req.close().timeout(
            const Duration(seconds: 10),
            onTimeout: () => throw requestTimeout('杭师大教务 SSO 响应超时'),
          );

      if (currentUri.host.contains('jwxt.hznu.edu.cn')) {
        _mergeCookies(_cookies, resp.cookies);
        _activeBaseUri = Uri(
          scheme: currentUri.scheme,
          host: currentUri.host,
          port: currentUri.hasPort ? currentUri.port : null,
        );
      }

      final location = resp.headers.value(HttpHeaders.locationHeader);
      if (_isAtrustGateway(currentUri, location: location)) {
        await resp.drain<void>();
        throw ExceptionWithMessage(
          '当前处于校外网络，杭师大教务系统受 aTrust 零信任网关保护。请连接校园网 Wi-Fi 或开启杭师大 VPN 后再刷新课表与成绩。',
        );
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

      final finalBody = await readResponseBody(resp, context: '杭师大教务 SSO');
      if (_isAtrustGateway(currentUri, body: finalBody)) {
        throw ExceptionWithMessage(
          '当前处于校外网络，杭师大教务系统受 aTrust 零信任网关保护。请连接校园网 Wi-Fi 或开启杭师大 VPN 后再刷新课表与成绩。',
        );
      }
      break;
    }

    if (!isLoggedIn) {
      throw ExceptionWithMessage("杭师大教务登录未能获取 JSESSIONID 会话凭据");
    }

    _sessionGeneration++;
    DiagnosticLogService.instance.record(
      module: 'HznuJwxt',
      operation: 'login',
      requestUri: _activeBaseUri,
      message: '杭师大教务会话建立成功 (gen=$_sessionGeneration)',
    );
    return true;
  }

  Uri _buildUri(String pathAndQuery) => _activeBaseUri.resolve(pathAndQuery);

  /// 封装教务请求并附加 Cookies 与标准请求头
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
    request.cookies.addAll(_cookies.values);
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

  /// 获取课表（带 Tuple 返回值与容灾读取）
  Future<Tuple<Exception?, Iterable<Session>>> getTimetable(
    HttpClient httpClient,
    String year,
    String semester,
  ) async {
    final xnm = normalizeAcademicYear(year);
    final xqm = normalizeTermCode(semester);
    final cacheKey = 'hznu_timetable_${xnm}_$xqm';
    final uri = _buildUri('/jwglxt/kbcx/xskbcx_cxXsKb.html');

    try {
      final request = await _openRequest(
        httpClient,
        'POST',
        uri,
        formBody: {'xnm': xnm, 'xqm': xqm},
      );

      final response = await request.close().timeout(
            const Duration(seconds: 10),
            onTimeout: () => throw requestTimeout('杭师大课表获取超时'),
          );

      final body = await readResponseText(
        response,
        context: '杭师大课表查询',
        expectJson: true,
        requestUri: uri,
      );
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
            context: '杭师大课表', requestUri: uri, stackTrace: stackTrace),
        const <Session>[],
      );
    }
  }

  /// 依次尝试正方教务主路径与兼容备用路径（遇到 404 时自动切换，不误吞登录失效或网络错）
  Future<({Uri uri, String body})> _postJsonWithFallback(
    HttpClient httpClient,
    List<String> paths, {
    required String context,
    required Map<String, String> formBody,
    required String timeoutMessage,
  }) async {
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
      if (response.statusCode == HttpStatus.notFound && i + 1 < paths.length) {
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

  /// 获取成绩单
  Future<Tuple<Exception?, Iterable<Grade>>> getTranscript(
      HttpClient httpClient) async {
    const cacheKey = 'hznu_transcript_cache';
    const paths = [
      '/jwglxt/cjcx/cjcx_cxDgXscj.html?doType=query&gnmkdm=N305005',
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
    final uri = _buildUri(
        '/jwglxt/zycjtj/xszgkc_cxXsZgkcIndex.html?doType=query&queryModel.showCount=5000');

    try {
      final request = await _openRequest(
        httpClient,
        'POST',
        uri,
        formBody: {
          'xnm': '',
          'xqm': '',
          'queryModel.showCount': '5000',
          'queryModel.currentPage': '1',
        },
      );
      final response = await request.close().timeout(
            const Duration(seconds: 10),
            onTimeout: () => throw requestTimeout('杭师大主修成绩超时'),
          );

      final body = await readResponseText(
        response,
        context: '杭师大主修成绩',
        expectJson: true,
        requestUri: uri,
      );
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
            context: '杭师大主修成绩', requestUri: uri, stackTrace: stackTrace),
        Tuple([0.0, 0.0], '{}'),
      );
    }
  }

  /// 获取考试日程
  Future<Tuple<Exception?, Iterable<ExamDto>>> getExamsDto(
      HttpClient httpClient) async {
    const paths = [
      '/jwglxt/kwgl/kscx_cxXsksxxIndex.html?doType=query&gnmkdm=N358105',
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
