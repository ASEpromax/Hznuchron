import 'dart:async';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:url_launcher/url_launcher_string.dart';

import '../zjuServices/response_utils.dart';
import 'hznu_auth.dart';
import 'hznu_jwxt.dart';

enum JwxtNetworkState {
  checking,
  campusReady,
  needsAtrust,
  unreachable,
}

class JwxtNetworkProbeResult {
  final JwxtNetworkState state;
  final String summary;

  const JwxtNetworkProbeResult(this.state, this.summary);

  bool get needsAction =>
      state == JwxtNetworkState.needsAtrust ||
      state == JwxtNetworkState.unreachable;
}

/// 杭州师范大学教务网络环境探测与深信服 aTrust 一键唤起辅助类。
class HznuNetworkProbe {
  HznuNetworkProbe._();

  static const String atrustPortalUrl = 'https://atrust.hznu.edu.cn';
  static const MethodChannel _channel = MethodChannel('celechron/atrust');

  /// 探测当前网络能否直连校内教务网（http://jwxt.hznu.edu.cn）。
  /// 非阻断、轻量 2-3 跳，精准区分：校内/aTrust 已通、校外被 aTrust 拦截、网络不可达。
  static Future<JwxtNetworkProbeResult> probeJwxt({
    HttpClient? httpClient,
  }) async {
    final ownsClient = httpClient == null;
    final client = httpClient ??
        (HttpClient()..connectionTimeout = const Duration(seconds: 3));

    try {
      Uri currentUri = Uri.parse('${HznuJwxt.jwxtBaseUrl}/');
      const maxHops = 3;

      for (var hop = 0; hop <= maxHops; hop++) {
        if (currentUri.host.toLowerCase().contains('atrust.hznu.edu.cn')) {
          return const JwxtNetworkProbeResult(
            JwxtNetworkState.needsAtrust,
            '当前处于校外网络，课表与成绩需连接校园网或开启 aTrust',
          );
        }

        final req = await client.getUrl(currentUri).timeout(
              const Duration(seconds: 4),
              onTimeout: () => throw TimeoutException('教务网络探测超时'),
            );
        req.followRedirects = false;
        req.headers.set(HttpHeaders.userAgentHeader, HznuAuth.desktopUserAgent);

        final resp = await req.close().timeout(
              const Duration(seconds: 4),
              onTimeout: () => throw TimeoutException('教务网络探测响应超时'),
            );

        final location = resp.headers.value(HttpHeaders.locationHeader);
        final serverHeader =
            resp.headers.value(HttpHeaders.serverHeader)?.toLowerCase() ?? '';

        if (locationIndicatesAtrustGateway(location) ||
            (isHttpRedirectStatus(resp.statusCode) &&
                serverHeader.contains('sangine'))) {
          await resp.drain<void>();
          return const JwxtNetworkProbeResult(
            JwxtNetworkState.needsAtrust,
            '当前处于校外网络，课表与成绩需连接校园网或开启 aTrust',
          );
        }

        if (isHttpRedirectStatus(resp.statusCode) &&
            location != null &&
            location.isNotEmpty) {
          await resp.drain<void>();
          final nextUri = currentUri.resolve(location);
          if (nextUri.host.toLowerCase().contains('atrust.hznu.edu.cn')) {
            return const JwxtNetworkProbeResult(
              JwxtNetworkState.needsAtrust,
              '当前处于校外网络，课表与成绩需连接校园网或开启 aTrust',
            );
          }
          if (nextUri.host.toLowerCase().contains('jwxt.hznu.edu.cn') &&
              nextUri.path.toLowerCase().contains('/jwglxt/')) {
            return const JwxtNetworkProbeResult(
              JwxtNetworkState.campusReady,
              '已接入校园网 / aTrust，登录后可直接同步课表与成绩',
            );
          }
          if (hop < maxHops) {
            currentUri = nextUri;
            continue;
          }
        }

        final body = await readResponseBody(resp, context: '教务网络探测');
        if (bodyIndicatesAtrustGateway(body)) {
          return const JwxtNetworkProbeResult(
            JwxtNetworkState.needsAtrust,
            '当前处于校外网络，课表与成绩需连接校园网或开启 aTrust',
          );
        }

        if (resp.statusCode >= 200 &&
            resp.statusCode < 400 &&
            currentUri.host.toLowerCase().contains('jwxt.hznu.edu.cn')) {
          return const JwxtNetworkProbeResult(
            JwxtNetworkState.campusReady,
            '已接入校园网 / aTrust，登录后可直接同步课表与成绩',
          );
        }

        return JwxtNetworkProbeResult(
          JwxtNetworkState.unreachable,
          '教务网暂不可用 (HTTP ${resp.statusCode})，仍可先登录统一身份认证',
        );
      }

      return const JwxtNetworkProbeResult(
        JwxtNetworkState.unreachable,
        '教务网络探测跳转过多，仍可先登录统一身份认证',
      );
    } on SocketException {
      return const JwxtNetworkProbeResult(
        JwxtNetworkState.unreachable,
        '暂时无法连上杭师大教务网，请检查校园网或开启 aTrust',
      );
    } on TimeoutException {
      return const JwxtNetworkProbeResult(
        JwxtNetworkState.unreachable,
        '连接杭师大教务网超时，请检查校园网或开启 aTrust',
      );
    } on Object {
      return const JwxtNetworkProbeResult(
        JwxtNetworkState.unreachable,
        '教务网络检测异常，仍可先登录统一身份认证',
      );
    } finally {
      if (ownsClient) {
        client.close(force: true);
      }
    }
  }

  /// 一键打开深信服 aTrust 客户端；未安装或非 Android 时自动打开学校 aTrust 网页入口。
  static Future<bool> launchAtrust() async {
    if (Platform.isAndroid) {
      try {
        final launched = await _channel.invokeMethod<bool>('launch');
        if (launched == true) return true;
      } on Object {
        // 原生通道不可用或未安装时降级至外部浏览器
      }
    }
    try {
      return await launchUrlString(
        atrustPortalUrl,
        mode: LaunchMode.externalApplication,
      );
    } on Object {
      return false;
    }
  }

  /// 判断一组错误消息中是否包含 aTrust / 校外网络拦截提示
  static bool hasAtrustMessage(Iterable<String?> messages) {
    for (final raw in messages) {
      if (raw == null || raw.trim().isEmpty) continue;
      final lower = raw.toLowerCase();
      if (lower.contains('atrust') || lower.contains('校外网络')) {
        return true;
      }
    }
    return false;
  }
}
