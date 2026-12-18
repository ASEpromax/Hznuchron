import 'dart:async';
import 'dart:collection';
import 'dart:convert';
import 'dart:io';

import 'package:celechron/design/reauth_input.dart';
import 'package:celechron/http/hznuServices/hznu_auth.dart';
import 'package:celechron/http/hznuServices/hznu_jwxt.dart';
import 'package:celechron/http/hznuServices/hznu_network_probe.dart';
import 'package:celechron/http/ugrs_spider.dart';
import 'package:celechron/http/zjuServices/exceptions.dart';
import 'package:celechron/model/exams_dto.dart';
import 'package:celechron/model/grade.dart';
import 'package:celechron/model/session.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:flutter_test/flutter_test.dart';

const _samplePcHtml = '''
<div id="fidoLoginDiv">
  <form id="loginFromId" action="/authserver/login">
    <span id="showErrorTip"></span>
    <input type="hidden" name="lt" id="lt" value="" />
    <input type="hidden" id="execution" name="execution" value="e1s1" />
  </form>
</div>
<div id="pwdLoginDiv">
  <form id="pwdFromId" action="/authserver/login">
    <span id="showErrorTip" class="form-error"></span>
    <input type="hidden" id="_eventId" name="_eventId" value="submit" />
    <input type="hidden" id="cllt" name="cllt" value="userNameLogin">
    <input type="hidden" id="dllt" name="dllt" value="generalLogin">
    <input type="hidden" id="lt" name="lt" value="LT-123" />
    <input type="hidden" value="RJdlBIsoL6W2kosa" id="pwdEncryptSalt" />
    <input type="hidden" name="execution" id="execution" value="e2s1" />
  </form>
</div>
''';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  setUp(() {
    FlutterSecureStorage.setMockInitialValues({});
    HznuAuth.reAuthPromptOverride = null;
  });

  tearDown(() {
    HznuAuth.reAuthPromptOverride = null;
  });

  group('HznuAuth HTML & Crypto parsing', () {
    test('extractPwdEncryptSalt 支持属性乱序与 JS 变量回退', () {
      expect(HznuAuth.extractPwdEncryptSalt(_samplePcHtml), 'RJdlBIsoL6W2kosa');

      const reorderedMobile = '''
        <input type="hidden" name="pwdEncryptSalt" data-x="1" value='AbCdEfGh12345678' />
      ''';
      expect(
          HznuAuth.extractPwdEncryptSalt(reorderedMobile), 'AbCdEfGh12345678');

      const jsFallback = '''
        <script>var pwdDefaultEncryptSalt = "ZzYyXxWw11223344";</script>
      ''';
      expect(HznuAuth.extractPwdEncryptSalt(jsFallback), 'ZzYyXxWw11223344');
    });

    test('extractHiddenInputValue 优先从 pwdFromId 提取 execution 和 lt', () {
      expect(HznuAuth.extractHiddenInputValue(_samplePcHtml, 'execution'),
          'e2s1');
      expect(HznuAuth.extractHiddenInputValue(_samplePcHtml, 'lt'), 'LT-123');
    });

    test('extractErrorMessage 跳过 FIDO 表单中的空 showErrorTip', () {
      const errorHtml = '''
        <div id="fidoLoginDiv"><span id="showErrorTip">   </span></div>
        <div id="pwdLoginDiv"><span id="showErrorTip" class="form-error">您提供的用户名或者密码有误</span></div>
      ''';
      expect(HznuAuth.extractErrorMessage(errorHtml), '您提供的用户名或者密码有误');
    });

    test('encryptPassword 输出与官方 CryptoJS AES-128-CBC PKCS7 完全一致', () {
      final cipher = HznuAuth.encryptPassword(
        'MyPassword123!@#',
        'e43YCggF2hwec2sy',
        prefixOverride:
            'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/',
        ivOverride: '1234567890123456',
      );
      expect(
        cipher,
        'k8ff3mYjBJSAYJ+v15pMM1j3LOGOi5cE0DI0mL3mi3GPA5nohnncNk/ienB0Eo5mZMsYd8VmVgKWV4vblnQa3iiUfF2dXF1d0l60OJITwrjPXABAV9KWBNrbQrmTQuKZ',
      );
    });

    test('isActiveCookie 正确过滤 Max-Age=0 与空值删除 Cookie', () {
      final deleted = Cookie('CASTGC', '')..maxAge = 0;
      final expired = Cookie('CASTGC', 'TGT-old')
        ..expires = DateTime.now().subtract(const Duration(minutes: 1));
      final valid = Cookie('CASTGC', 'TGT-valid-123');

      expect(HznuAuth.isActiveCookie(deleted), isFalse);
      expect(HznuAuth.isActiveCookie(expired), isFalse);
      expect(HznuAuth.isActiveCookie(valid), isTrue);
    });

    test('默认 CAS service 指向杭师大内网 HTTP 80 端口与 jznewsixlogin 真实回调', () {
      expect(HznuAuth.jwxtBaseUrl, 'http://jwxt.hznu.edu.cn');
      expect(HznuAuth.jwxtSsoPath, '/sso/jznewsixlogin');
      expect(
        HznuAuth.casServiceLoginUri.queryParameters['service'],
        'http://jwxt.hznu.edu.cn/sso/jznewsixlogin',
      );
    });

    test('LoginException 经 exceptionFrom 包装后短文案保留原始错误原因', () {
      final wrapped = exceptionFrom(
        LoginException('杭师大统一认证失败：您提供的用户名或者密码有误'),
        context: '无法登录统一身份认证',
        requestUri: HznuAuth.casServiceLoginUri,
      );
      expect(
        shortErrorText(wrapped),
        '无法登录统一身份认证：杭师大统一认证失败：您提供的用户名或者密码有误',
      );
    });
  });

  group('HznuAuth HTTP handshake', () {
    test('成功登录过滤 CASTGC=; Max-Age=0、发送单 UA 与 Content-Length、并暂存一次性 ticket',
        () async {
      const username = '2024211401017';
      await HznuAuth.clearCachedSsoCookie(username);

      final client = _ScriptedHttpClient()
        ..expectGet(
          HznuAuth.casServiceLoginUri,
          _ScriptedResponse(
            statusCode: HttpStatus.ok,
            cookies: [
              Cookie('route', 'node-a'),
              Cookie('JSESSIONID', 'sess-1'),
              Cookie('CASTGC', '')..maxAge = 0,
            ],
            body: _samplePcHtml,
          ),
        )
        ..expectGetMatching(
          (uri) =>
              uri.path == '/authserver/checkNeedCaptcha.htl' &&
              uri.queryParameters['username'] == username,
          _ScriptedResponse(
            statusCode: HttpStatus.ok,
            cookies: [Cookie('CASTGC', '')..maxAge = 0],
            body: '{"isNeed":false}',
          ),
        )
        ..expectPost(
          HznuAuth.casServiceLoginUri,
          _ScriptedResponse(
            statusCode: HttpStatus.found,
            headers: {
              HttpHeaders.locationHeader:
                  'http://jwxt.hznu.edu.cn/sso/jznewsixlogin?ticket=ST-999',
            },
            cookies: [Cookie('CASTGC', 'TGT-real-session')],
          ),
        );

      final cookie =
          await HznuAuth.getSsoCookie(client, username, '  secret123 \n');
      expect(cookie, isNotNull);
      expect(cookie!.name, 'CASTGC');
      expect(cookie.value, 'TGT-real-session');

      // 验证 POST 请求头干净（单 UA、显式 Content-Length、无空 CASTGC）
      final postReq = client.requests.last;
      expect(postReq.headers[HttpHeaders.userAgentHeader], hasLength(1));
      expect(postReq.contentLength, postReq.body.length);
      expect(postReq.cookies.map((c) => c.name), isNot(contains('CASTGC')));
      expect(postReq.cookies.map((c) => c.name),
          containsAll(['route', 'JSESSIONID']));

      // 验证初始 ticket 可一次性取出消费，第二次取为空
      final ticketUri = HznuAuth.takeInitialTicketUrl(cookie);
      expect(ticketUri.toString(),
          'http://jwxt.hznu.edu.cn/sso/jznewsixlogin?ticket=ST-999');
      expect(HznuAuth.takeInitialTicketUrl(cookie), isNull);
    });

    test('页面需要加密但无法提取 salt 时报错而不是静默发明文', () async {
      const username = '2024211409999';
      await HznuAuth.clearCachedSsoCookie(username);

      final client = _ScriptedHttpClient()
        ..expectGet(
          HznuAuth.casServiceLoginUri,
          _ScriptedResponse(
            statusCode: HttpStatus.ok,
            cookies: [Cookie('JSESSIONID', 'sess-2')],
            body: '''
              <script src="/authserver/encrypt.js"></script>
              <form id="pwdFromId"><input name="execution" value="e1s1" /></form>
            ''',
          ),
        );

      await expectLater(
        () => HznuAuth.getSsoCookie(client, username, 'secret123'),
        throwsA(isA<LoginException>().having(
          (e) => e.toString(),
          'message',
          contains('密码加密盐值'),
        )),
      );
    });

    test('isReAuthLoginUri 与 isExternalTicketRedirect 严格区分二次验证页与真实教务 ticket',
        () {
      final reAuthUri = Uri.parse(
        'https://authserver.hznu.edu.cn/authserver/reAuthCheck/reAuthLoginView.do'
        '?service=http%3A%2F%2Fjwxt.hznu.edu.cn%2Fsso%2Fjznewsixlogin',
      );
      final ticketUri = Uri.parse(
        'http://jwxt.hznu.edu.cn/sso/jznewsixlogin?ticket=ST-12345',
      );
      expect(HznuAuth.isReAuthLoginUri(reAuthUri), isTrue);
      expect(HznuAuth.isExternalTicketRedirect(reAuthUri), isFalse);
      expect(HznuAuth.isReAuthLoginUri(ticketUri), isFalse);
      expect(HznuAuth.isExternalTicketRedirect(ticketUri), isTrue);
    });

    test('parseReAuthPage 正确解析 reAuthParams 与短信/邮箱可选验证方式', () {
      const reAuthHtml = '''
        <script>
          var reAuthParams = {
            service: "http://jwxt.hznu.edu.cn/sso/jznewsixlogin",
            reAuthType: "3",
            isMultifactor: "true",
            isSleepAccount: "0",
            ipAnomaly: 0,
            reAuthUserId: "2024211401017",
            pwdEncryptSalt: "RJdlBIsoL6W2kosa"
          };
        </script>
        <div class="reauth-tab-item" data-type="3" data-name="手机动态码"></div>
        <div class="reauth-tab-more-item" id="11" data-name="邮箱验证码"></div>
      ''';
      final pageUri = Uri.parse(
        'https://authserver.hznu.edu.cn/authserver/reAuthCheck/reAuthLoginView.do',
      );
      final info = HznuAuth.parseReAuthPage(
        reAuthHtml,
        pageUri,
        fallbackUsername: '2024211401017',
        fallbackService: 'http://jwxt.hznu.edu.cn/sso/jznewsixlogin',
      );
      expect(info.service, 'http://jwxt.hznu.edu.cn/sso/jznewsixlogin');
      expect(info.reAuthType, '3');
      expect(info.isMultifactor, 'true');
      expect(info.isSleepAccount, '0');
      expect(info.ipAnomaly, 0);
      expect(info.reAuthUserId, '2024211401017');
      expect(info.pwdEncryptSalt, 'RJdlBIsoL6W2kosa');
      expect(
        info.availableInteractiveMethods.map((m) => m.type).toList(),
        ['3', '11'],
      );
      expect(HznuAuth.authCodeTypeNameFor('3'), 'reAuthDynamicCodeType');
      expect(HznuAuth.authCodeTypeNameFor('11'), 'reAuthEmailDynamicCodeType');
    });

    group('二次验证发码', () {
      final view = Uri.parse(
        'https://authserver.hznu.edu.cn/authserver/reAuthCheck/reAuthLoginView.do',
      );
      final send = view.resolve('../dynamicCode/getDynamicCodeByReauth.do');
      const expired = '{"errCode":"206302","message":"请求超时重定向",'
          '"success":false,"data":"https://authserver.hznu.edu.cn/authserver/login"}';

      _ScriptedResponse page(String id, {String path = '/authserver/'}) =>
          _ScriptedResponse(
            statusCode: 200,
            cookies: [
              Cookie('JSESSIONID', id),
              Cookie('CASTGC', '')
                ..path = path
                ..maxAge = 0,
            ],
            body:
                r'var reAuthParams = {service:"http:\/\/jwxt.hznu.edu.cn\/sso\/jznewsixlogin",'
                'reAuthType:"3",reAuthUserId:"$id"};',
          );

      late _ScriptedHttpClient client;
      void startLogin({String path = '/authserver/'}) {
        client = _ScriptedHttpClient()
          ..expectGet(
            HznuAuth.casServiceLoginUri,
            _ScriptedResponse(
              statusCode: 302,
              headers: {HttpHeaders.locationHeader: view.toString()},
              cookies: [Cookie('CASTGC', 'TGT-test')..path = '/authserver'],
            ),
          )
          ..expectGet(view, page('first', path: path));
      }

      setUp(() => startLogin());

      Future<ReAuthSendResult> sendCode({bool submit = false}) async {
        late ReAuthSendResult result;
        String? submitError;
        HznuAuth.reAuthPromptOverride = ({
          required initialType,
          required methods,
          required onSendCode,
          required onSubmit,
          required onSwitchMethod,
          required showTrustOption,
          description,
        }) async {
          result = await onSendCode(initialType);
          if (submit && result.ok) {
            submitError = await onSubmit(initialType, '123456', false);
          }
          return false;
        };
        await expectLater(
          HznuAuth.getSsoCookie(client, 'test-user', 'test-password'),
          throwsA(isA<LoginException>().having(
            (e) => e.toString(),
            '取消弹窗',
            contains('已取消'),
          )),
        );
        if (submit && result.ok) expect(submitError, contains('重新登录'));
        return result;
      }

      test('同一路径的删除仍然生效', () async {
        startLogin(path: '/authserver');
        client.expectPost(
            send,
            _ScriptedResponse(
                statusCode: 200,
                body: '{"res":"code_time_fail","codeTime":10}'));
        await sendCode();
        expect(client.requests.last.cookies.map((c) => c.name),
            isNot(contains('CASTGC')));
      });

      test('二次验证页清理另一条路径的 CASTGC 不影响发码，拒绝原因可见', () async {
        client.expectPost(
            send,
            _ScriptedResponse(
                statusCode: 200, body: '{"success":false,"message":"未绑定手机号"}'));
        final result = await sendCode();
        expect(result.ok, isFalse);
        expect(result.message, '未绑定手机号');
        expect(client.requests.last.cookies.map((c) => c.value),
            contains('TGT-test'));
      });

      test('206302 后重载一次，使用新会话和新页面参数发码并提交', () async {
        client
          ..expectPost(send, _ScriptedResponse(statusCode: 200, body: expired))
          ..expectGet(view, page('fresh'))
          ..expectPost(send,
              _ScriptedResponse(statusCode: 200, body: '{"res":"success"}'))
          ..expectPost(view.resolve('reAuthSubmit.do'),
              _ScriptedResponse(statusCode: 200, body: '{"errCode":206302}'));
        final result = await sendCode(submit: true);
        expect(result.ok, isTrue, reason: result.message);
        final retry = client.requests.where((r) => r.uri == send).last;
        expect(Uri.splitQueryString(utf8.decode(retry.body)), {
          'userName': 'fresh',
          'authCodeTypeName': 'reAuthDynamicCodeType',
        });
        expect({for (final c in retry.cookies) c.name: c.value},
            {'CASTGC': 'TGT-test', 'JSESSIONID': 'fresh'});
        expect(
            Uri.splitQueryString(
                utf8.decode(client.requests.last.body))['service'],
            'http://jwxt.hznu.edu.cn/sso/jznewsixlogin');
      });

      test('重载后验证方式发生变化时不再发送短信', () async {
        client
          ..expectPost(send, _ScriptedResponse(statusCode: 200, body: expired))
          ..expectGet(
            view,
            _ScriptedResponse(
              statusCode: 200,
              body: 'var reAuthParams = {reAuthType:"10"};',
            ),
          );
        final result = await sendCode();
        expect(result.ok, isFalse);
        expect(result.message, contains('重新登录'));
        expect(client.requests.where((r) => r.uri == send), hasLength(1));
      });

      test('连续会话失效停止重试，提示重新登录', () async {
        client
          ..expectPost(send, _ScriptedResponse(statusCode: 200, body: expired))
          ..expectGet(view, page('fresh'))
          ..expectPost(send, _ScriptedResponse(statusCode: 200, body: expired));
        final result = await sendCode();
        expect(result.ok, isFalse);
        expect(result.message, contains('重新登录'));
        expect(result.message, contains('206302'));
        expect(client.requests.where((r) => r.uri == send), hasLength(2));
      });

      test('限流保留 message 和冷却时间，不重发', () async {
        client.expectPost(
            send,
            _ScriptedResponse(
                statusCode: 200,
                body:
                    '{"res":"code_time_fail","returnMessage":"","message":"请稍等","codeTime":"42"}'));
        final result = await sendCode();
        expect(result.ok, isFalse);
        expect(result.message, '请稍等');
        expect(result.cooldownSeconds, 42);
        expect(client.requests.where((r) => r.uri == send), hasLength(1));
      });
    });

    test('触发短信二次安全验证时完成发送/提交/信任设备/换票并持久化可信 Cookie', () async {
      const username = '2024211408888';
      await HznuAuth.clearCachedSsoCookie(username);
      await HznuAuth.clearTrustCookies(username);

      final reAuthUri = Uri.parse(
        'https://authserver.hznu.edu.cn/authserver/reAuthCheck/reAuthLoginView.do'
        '?service=http%3A%2F%2Fjwxt.hznu.edu.cn%2Fsso%2Fjznewsixlogin',
      );
      const reAuthSmsHtml = '''
        <script>
          var reAuthParams = {
            service: "http://jwxt.hznu.edu.cn/sso/jznewsixlogin",
            reAuthType: "3",
            isMultifactor: "true",
            isSleepAccount: "0",
            ipAnomaly: 0,
            reAuthUserId: "2024211408888"
          };
        </script>
      ''';

      final client = _ScriptedHttpClient()
        ..expectGet(
          HznuAuth.casServiceLoginUri,
          _ScriptedResponse(
            statusCode: HttpStatus.ok,
            cookies: [Cookie('route', 'node-a'), Cookie('JSESSIONID', 's-1')],
            body: _samplePcHtml,
          ),
        )
        ..expectGetMatching(
          (uri) => uri.path == '/authserver/checkNeedCaptcha.htl',
          _ScriptedResponse(
            statusCode: HttpStatus.ok,
            body: '{"isNeed":false}',
          ),
        )
        ..expectPost(
          HznuAuth.casServiceLoginUri,
          _ScriptedResponse(
            statusCode: HttpStatus.found,
            headers: {HttpHeaders.locationHeader: reAuthUri.toString()},
            cookies: [Cookie('CASTGC', 'TGT-reauth-1')],
          ),
        )
        ..expectGet(
          reAuthUri,
          _ScriptedResponse(
            statusCode: HttpStatus.ok,
            body: reAuthSmsHtml,
          ),
        )
        ..expectPost(
          Uri.parse(
            'https://authserver.hznu.edu.cn/authserver/dynamicCode/getDynamicCodeByReauth.do',
          ),
          _ScriptedResponse(
            statusCode: HttpStatus.ok,
            body:
                '{"res":"success","returnMessage":"短信已发送至","mobile":"138****1234","codeTime":60}',
          ),
        )
        ..expectPost(
          Uri.parse(
            'https://authserver.hznu.edu.cn/authserver/reAuthCheck/reAuthSubmit.do',
          ),
          _ScriptedResponse(
            statusCode: HttpStatus.ok,
            cookies: [Cookie('TRUST_DEVICE_TOKEN', 'trusted-xyz')],
            body: '{"code":"reAuth_success"}',
          ),
        )
        ..expectGet(
          HznuAuth.casServiceLoginUri,
          _ScriptedResponse(
            statusCode: HttpStatus.found,
            headers: {
              HttpHeaders.locationHeader:
                  'http://jwxt.hznu.edu.cn/sso/jznewsixlogin?ticket=ST-AFTER-REAUTH',
            },
          ),
        );

      HznuAuth.reAuthPromptOverride = ({
        required initialType,
        required methods,
        required onSendCode,
        required onSubmit,
        required onSwitchMethod,
        required showTrustOption,
        description,
      }) async {
        expect(initialType, '3');
        expect(showTrustOption, isTrue);
        final sendRes = await onSendCode(initialType);
        expect(sendRes.ok, isTrue);
        expect(sendRes.message, '短信已发送至138****1234');
        expect(sendRes.cooldownSeconds, 60);
        final submitErr = await onSubmit(initialType, '654321', true);
        expect(submitErr, isNull);
        return true;
      };

      final cookie = await HznuAuth.getSsoCookie(client, username, 'secret123');
      expect(cookie, isNotNull);
      expect(cookie!.value, 'TGT-reauth-1');
      expect(
        HznuAuth.takeInitialTicketUrl(cookie).toString(),
        'http://jwxt.hznu.edu.cn/sso/jznewsixlogin?ticket=ST-AFTER-REAUTH',
      );

      final submitReq = client.requests
          .firstWhere((r) => r.uri.path.endsWith('/reAuthSubmit.do'));
      final submitBody = utf8.decode(submitReq.body);
      expect(submitBody, contains('reAuthType=3'));
      expect(submitBody, contains('dynamicCode=654321'));
      expect(submitBody, contains('skipTmpReAuth=true'));

      // 下一次使用全新 HttpClient 登录时，应自动携带已持久化的可信设备 Cookie
      final client2 = _ScriptedHttpClient()
        ..expectGet(
          HznuAuth.casServiceLoginUri,
          _ScriptedResponse(
            statusCode: HttpStatus.ok,
            cookies: [Cookie('route', 'node-b'), Cookie('JSESSIONID', 's-2')],
            body: _samplePcHtml,
          ),
        )
        ..expectGetMatching(
          (uri) => uri.path == '/authserver/checkNeedCaptcha.htl',
          _ScriptedResponse(statusCode: HttpStatus.ok, body: '{"isNeed":false}'),
        )
        ..expectPost(
          HznuAuth.casServiceLoginUri,
          _ScriptedResponse(
            statusCode: HttpStatus.found,
            headers: {
              HttpHeaders.locationHeader:
                  'http://jwxt.hznu.edu.cn/sso/jznewsixlogin?ticket=ST-TRUSTED',
            },
            cookies: [Cookie('CASTGC', 'TGT-reauth-2')],
          ),
        );
      final cookie2 =
          await HznuAuth.getSsoCookie(client2, username, 'secret123');
      expect(cookie2?.value, 'TGT-reauth-2');
      final firstReqCookies = {
        for (final c in client2.requests.first.cookies) c.name: c.value
      };
      expect(firstReqCookies['TRUST_DEVICE_TOKEN'], 'trusted-xyz');
    });

    test('reAuthLoginView.do 为密码二次确认（reAuthType=2）时无感自动完成', () async {
      const username = '2024211407777';
      await HznuAuth.clearCachedSsoCookie(username);
      await HznuAuth.clearTrustCookies(username);

      final reAuthUri = Uri.parse(
        'https://authserver.hznu.edu.cn/authserver/reAuthCheck/reAuthLoginView.do'
        '?service=http%3A%2F%2Fjwxt.hznu.edu.cn%2Fsso%2Fjznewsixlogin',
      );
      const reAuthPwdHtml = '''
        <script>
          var reAuthParams = {
            service: "http://jwxt.hznu.edu.cn/sso/jznewsixlogin",
            reAuthType: "2",
            isMultifactor: "true",
            isSleepAccount: "0",
            ipAnomaly: 1,
            pwdEncryptSalt: "RJdlBIsoL6W2kosa"
          };
        </script>
      ''';

      final client = _ScriptedHttpClient()
        ..expectGet(
          HznuAuth.casServiceLoginUri,
          _ScriptedResponse(
            statusCode: HttpStatus.ok,
            cookies: [Cookie('route', 'node-a'), Cookie('JSESSIONID', 's-3')],
            body: _samplePcHtml,
          ),
        )
        ..expectGetMatching(
          (uri) => uri.path == '/authserver/checkNeedCaptcha.htl',
          _ScriptedResponse(statusCode: HttpStatus.ok, body: '{"isNeed":false}'),
        )
        ..expectPost(
          HznuAuth.casServiceLoginUri,
          _ScriptedResponse(
            statusCode: HttpStatus.found,
            headers: {HttpHeaders.locationHeader: reAuthUri.toString()},
            cookies: [Cookie('CASTGC', 'TGT-pwd-reauth')],
          ),
        )
        ..expectGet(
          reAuthUri,
          _ScriptedResponse(statusCode: HttpStatus.ok, body: reAuthPwdHtml),
        )
        ..expectPost(
          Uri.parse(
            'https://authserver.hznu.edu.cn/authserver/reAuthCheck/reAuthSubmit.do',
          ),
          _ScriptedResponse(
            statusCode: HttpStatus.ok,
            body: '{"code":"reAuth_success"}',
          ),
        )
        ..expectGet(
          HznuAuth.casServiceLoginUri,
          _ScriptedResponse(
            statusCode: HttpStatus.found,
            headers: {
              HttpHeaders.locationHeader:
                  'http://jwxt.hznu.edu.cn/sso/jznewsixlogin?ticket=ST-PWD-OK',
            },
          ),
        );

      final cookie = await HznuAuth.getSsoCookie(client, username, 'secret123');
      expect(cookie?.value, 'TGT-pwd-reauth');
      expect(
        HznuAuth.takeInitialTicketUrl(cookie!).toString(),
        'http://jwxt.hznu.edu.cn/sso/jznewsixlogin?ticket=ST-PWD-OK',
      );
    });

    test('同响应 CASTGC+Max-Age=0 不误删有效票据，且 reAuth 页 302 跳回 login 时自动仅带 CASTGC 重试',
        () async {
      const username = '2024211406666';
      await HznuAuth.clearCachedSsoCookie(username);
      await HznuAuth.clearTrustCookies(username);

      final reAuthUri = Uri.parse(
        'https://authserver.hznu.edu.cn/authserver/reAuthCheck/reAuthLoginView.do'
        '?service=http%3A%2F%2Fjwxt.hznu.edu.cn%2Fsso%2Fjznewsixlogin',
      );
      const reAuthPwdHtml = '''
        <script>
          var reAuthParams = {
            service: "http://jwxt.hznu.edu.cn/sso/jznewsixlogin",
            reAuthType: "2",
            isMultifactor: "true",
            isSleepAccount: "0",
            pwdEncryptSalt: "RJdlBIsoL6W2kosa"
          };
        </script>
      ''';

      final client = _ScriptedHttpClient()
        ..expectGet(
          HznuAuth.casServiceLoginUri,
          _ScriptedResponse(
            statusCode: HttpStatus.ok,
            cookies: [
              Cookie('route', 'node-a'),
              Cookie('JSESSIONID', 'stale-sess'),
            ],
            body: _samplePcHtml,
          ),
        )
        ..expectGetMatching(
          (uri) => uri.path == '/authserver/checkNeedCaptcha.htl',
          _ScriptedResponse(statusCode: HttpStatus.ok, body: '{"isNeed":false}'),
        )
        ..expectPost(
          HznuAuth.casServiceLoginUri,
          _ScriptedResponse(
            statusCode: HttpStatus.found,
            headers: {HttpHeaders.locationHeader: reAuthUri.toString()},
            cookies: [
              Cookie('CASTGC', 'TGT-kept'),
              Cookie('CASTGC', '')..maxAge = 0,
            ],
          ),
        )
        // 首次携旧 JSESSIONID 请求 reAuthLoginView.do 被服务端 302 踢回 /authserver/login
        ..expectGet(
          reAuthUri,
          _ScriptedResponse(
            statusCode: HttpStatus.found,
            headers: {
              HttpHeaders.locationHeader:
                  'https://authserver.hznu.edu.cn/authserver/login',
            },
            cookies: [Cookie('CASTGC', '')..maxAge = 0],
          ),
        )
        // 自动仅携保留的 CASTGC 重试拉取 reAuthLoginView.do，成功返回 200 HTML
        ..expectGet(
          reAuthUri,
          _ScriptedResponse(
            statusCode: HttpStatus.ok,
            cookies: [Cookie('JSESSIONID', 'fresh-reauth-sess')],
            body: reAuthPwdHtml,
          ),
        )
        ..expectPost(
          Uri.parse(
            'https://authserver.hznu.edu.cn/authserver/reAuthCheck/reAuthSubmit.do',
          ),
          _ScriptedResponse(
            statusCode: HttpStatus.ok,
            body: '{"code":"reAuth_success"}',
          ),
        )
        ..expectGet(
          HznuAuth.casServiceLoginUri,
          _ScriptedResponse(
            statusCode: HttpStatus.found,
            headers: {
              HttpHeaders.locationHeader:
                  'http://jwxt.hznu.edu.cn/sso/jznewsixlogin?ticket=ST-RETRY-OK',
            },
          ),
        );

      final cookie = await HznuAuth.getSsoCookie(client, username, 'secret123');
      expect(cookie?.value, 'TGT-kept');
      expect(
        HznuAuth.takeInitialTicketUrl(cookie!).toString(),
        'http://jwxt.hznu.edu.cn/sso/jznewsixlogin?ticket=ST-RETRY-OK',
      );

      final reAuthGets = client.requests
          .where((r) => r.method == 'GET' && r.uri == reAuthUri)
          .toList();
      expect(reAuthGets, hasLength(2));
      expect(
        reAuthGets[0].cookies.any((c) => c.name == 'CASTGC' && c.value == 'TGT-kept'),
        isTrue,
      );
      expect(reAuthGets[1].cookies.map((c) => c.name).toList(), ['CASTGC']);

      final redacted = redactSensitive(
        '二次安全验证页发生了意外跳转 (https://authserver.hznu.edu.cn/authserver/login?ticket=secret)，请重新登录。',
      );
      expect(redacted, isNot(contains('secret')));
      expect(redacted, contains(')，请重新登录。'));
      expect(redacted, isNot(contains('%EF%BC%8C')));
    });
  });

  group('HznuJwxt & 正方教务模型解析', () {
    test('学年与学期参数规范为正方 xnm/xqm 格式', () {
      expect(HznuJwxt.normalizeAcademicYear('2024-2025'), '2024');
      expect(HznuJwxt.normalizeAcademicYear('2025'), '2025');
      expect(HznuJwxt.normalizeTermCode('1|秋'), '3');
      expect(HznuJwxt.normalizeTermCode('1|秋冬'), '3');
      expect(HznuJwxt.normalizeTermCode('2|春'), '12');
      expect(HznuJwxt.normalizeTermCode('2|春夏'), '12');
      expect(HznuJwxt.normalizeTermCode('3'), '3');
      expect(HznuJwxt.normalizeTermCode('12'), '12');
    });

    test('检测到校外 aTrust 零信任网关时抛出 AtrustGatewayException（不误判为登录态失效）',
        () async {
      final client = _ScriptedHttpClient()
        ..expectGet(
          Uri.parse('http://jwxt.hznu.edu.cn/sso/jznewsixlogin?ticket=ST-1'),
          _ScriptedResponse(
            statusCode: HttpStatus.temporaryRedirect,
            headers: {
              HttpHeaders.locationHeader:
                  'https://atrust.hznu.edu.cn:443/controller/v1/public/verify?t=abc',
            },
          ),
        );

      final jwxt = HznuJwxt();
      final ticketCookie = Cookie(
        'hznu_ticket',
        'http://jwxt.hznu.edu.cn/sso/jznewsixlogin?ticket=ST-1',
      );
      await expectLater(
        () => jwxt.login(client, ticketCookie),
        throwsA(allOf(
          isA<AtrustGatewayException>(),
          isNot(isA<LoginExpiredException>()),
          predicate<Object>((e) => e.toString().contains('aTrust')),
        )),
      );
      expect(jwxt.isBlockedByAtrust, isTrue);

      // 已被 aTrust 拦截后直接短路，不再发出无效 HTTP 请求，也不报“登录态已失效”
      final timetable = await jwxt.getTimetable(client, '2025-2026', '1|秋冬');
      expect(timetable.item1, isA<AtrustGatewayException>());
      expect(timetable.item1.toString(), isNot(contains('登录态已失效')));
      expect(client.requests, hasLength(1));
    });

    test('/sso/jznewsixlogin 多跳重定向按 Path 隔离 /sso 与 /jwglxt 的 JSESSIONID',
        () async {
      final ssoSessionCookie = Cookie('JSESSIONID', 'sso-only-cookie')
        ..path = '/sso';
      final routeCookie = Cookie('route', 'jwxt-node-1')..path = '/';
      final jwglxtSessionCookie = Cookie('JSESSIONID', 'jwglxt-real-session')
        ..path = '/jwglxt';

      final client = _ScriptedHttpClient()
        ..expectGet(
          Uri.parse('http://jwxt.hznu.edu.cn/sso/jznewsixlogin?ticket=ST-OK'),
          _ScriptedResponse(
            statusCode: HttpStatus.found,
            cookies: [ssoSessionCookie, routeCookie],
            headers: {
              HttpHeaders.locationHeader:
                  'http://jwxt.hznu.edu.cn/jwglxt/xtgl/index_initMenu.html?jsdm=xs',
            },
          ),
        )
        ..expectGet(
          Uri.parse(
              'http://jwxt.hznu.edu.cn/jwglxt/xtgl/index_initMenu.html?jsdm=xs'),
          _ScriptedResponse(
            statusCode: HttpStatus.ok,
            cookies: [jwglxtSessionCookie],
            body: '<html><title>教学管理信息服务平台</title><body>菜单加载成功</body></html>',
          ),
        )
        ..expectPost(
          Uri.parse(
              'http://jwxt.hznu.edu.cn/jwglxt/kbcx/xskbcx_cxXsKb.html?gnmkdm=N2151'),
          _ScriptedResponse(
            statusCode: HttpStatus.ok,
            headers: {HttpHeaders.contentTypeHeader: 'application/json'},
            body: '{"kbList":[]}',
          ),
        );

      final jwxt = HznuJwxt();
      final ticketCookie = Cookie(
        'hznu_ticket',
        'http://jwxt.hznu.edu.cn/sso/jznewsixlogin?ticket=ST-OK',
      );
      expect(await jwxt.login(client, ticketCookie), isTrue);
      expect(jwxt.isLoggedIn, isTrue);

      final result = await jwxt.getTimetable(client, '2025-2026', '1|秋冬');
      expect(result.item1, isNull);

      final kbReq = client.requests.last;
      final sentCookies = {for (final c in kbReq.cookies) c.name: c.value};
      expect(sentCookies['JSESSIONID'], 'jwglxt-real-session');
      expect(sentCookies['route'], 'jwxt-node-1');
    });

    test('落地页停留在未登录 login_slogin 时拒绝 JSESSIONID 假阳性', () async {
      final unauthCookie = Cookie('JSESSIONID', 'unauth-session')
        ..path = '/jwglxt';
      final client = _ScriptedHttpClient()
        ..expectGet(
          Uri.parse('http://jwxt.hznu.edu.cn/sso/jznewsixlogin?ticket=ST-BAD'),
          _ScriptedResponse(
            statusCode: HttpStatus.found,
            headers: {
              HttpHeaders.locationHeader:
                  'http://jwxt.hznu.edu.cn/jwglxt/xtgl/login_slogin.html',
            },
          ),
        )
        ..expectGet(
          Uri.parse('http://jwxt.hznu.edu.cn/jwglxt/xtgl/login_slogin.html'),
          _ScriptedResponse(
            statusCode: HttpStatus.ok,
            cookies: [unauthCookie],
            body:
                '<form><input id="yhm" name="yhm"><input id="mm" name="mm">采用统一身份认证登录</form>',
          ),
        );

      final jwxt = HznuJwxt();
      final ticketCookie = Cookie(
        'hznu_ticket',
        'http://jwxt.hznu.edu.cn/sso/jznewsixlogin?ticket=ST-BAD',
      );
      await expectLater(
        () => jwxt.login(client, ticketCookie),
        throwsA(isA<AuthenticationExpiredException>()),
      );
      expect(jwxt.isLoggedIn, isFalse);
    });

    test('从正方登录页提取真实 SSO service 与短页面前端跳转', () {
      const loginHtml = '''
        <a href="http://authserver.hznu.edu.cn/authserver/login?service=http://jwxt.hznu.edu.cn/sso/jznewsixlogin">
          采用统一身份认证登录
        </a>
      ''';
      expect(
        HznuJwxt.extractSsoServiceFromLoginPage(loginHtml).toString(),
        'http://jwxt.hznu.edu.cn/sso/jznewsixlogin',
      );

      const jsShim =
          '<html><script>window.location.href="/jwglxt/xtgl/index_initMenu.html";</script></html>';
      expect(
        HznuJwxt.extractClientRedirect(jsShim),
        '/jwglxt/xtgl/index_initMenu.html',
      );
      const realMenuHtml =
          '<html><body><nav class="navbar">菜单</nav><script>var u="/jwglxt/xtgl/index_initMenu.html";</script></body></html>';
      expect(HznuJwxt.extractClientRedirect(realMenuHtml), isNull);
    });

    test('HznuNetworkProbe 精准区分校内直连与校外 aTrust 两跳重定向', () async {
      final campusClient = _ScriptedHttpClient()
        ..expectGet(
          Uri.parse('http://jwxt.hznu.edu.cn/'),
          _ScriptedResponse(
            statusCode: HttpStatus.found,
            headers: {
              HttpHeaders.locationHeader:
                  'http://jwxt.hznu.edu.cn/jwglxt/xtgl/login_slogin.html',
            },
          ),
        );
      final campusResult =
          await HznuNetworkProbe.probeJwxt(httpClient: campusClient);
      expect(campusResult.state, JwxtNetworkState.campusReady);
      expect(campusResult.needsAction, isFalse);

      final offCampusClient = _ScriptedHttpClient()
        ..expectGet(
          Uri.parse('http://jwxt.hznu.edu.cn/'),
          _ScriptedResponse(
            statusCode: HttpStatus.temporaryRedirect,
            headers: {
              HttpHeaders.locationHeader: 'https://jwxt.hznu.edu.cn:443/',
            },
          ),
        )
        ..expectGet(
          Uri.parse('https://jwxt.hznu.edu.cn:443/'),
          _ScriptedResponse(
            statusCode: HttpStatus.temporaryRedirect,
            headers: {
              HttpHeaders.locationHeader:
                  'https://atrust.hznu.edu.cn:443/controller/v1/public/verify?t=abc',
            },
          ),
        );
      final offCampusResult =
          await HznuNetworkProbe.probeJwxt(httpClient: offCampusClient);
      expect(offCampusResult.state, JwxtNetworkState.needsAtrust);
      expect(offCampusResult.needsAction, isTrue);

      final sangineClient = _ScriptedHttpClient()
        ..expectGet(
          Uri.parse('http://jwxt.hznu.edu.cn/'),
          _ScriptedResponse(
            statusCode: HttpStatus.temporaryRedirect,
            headers: {
              HttpHeaders.serverHeader: 'Sangine',
              HttpHeaders.locationHeader: 'https://jwxt.hznu.edu.cn:443/',
            },
          ),
        );
      final sangineResult =
          await HznuNetworkProbe.probeJwxt(httpClient: sangineClient);
      expect(sangineResult.state, JwxtNetworkState.needsAtrust);

      expect(
        HznuNetworkProbe.hasAtrustMessage([null, '当前处于校外网络，受 aTrust 保护']),
        isTrue,
      );
      expect(
        HznuNetworkProbe.hasAtrustMessage([null, '作业查询出错：请求超时']),
        isFalse,
      );
    });

    test('UgrsSpider.parseEnrollmentYear 正确解析杭师大 4 位年份学号', () {
      final now = DateTime(2026, 12, 14);
      expect(UgrsSpider.parseEnrollmentYear('2024211401017', now), 2024);
      expect(UgrsSpider.parseEnrollmentYear('2023210000001', now), 2023);
      expect(UgrsSpider.parseEnrollmentYear('3240101234', now), 2024);
    });

    test('Session.fromZhengfang 正确解析正方 kbList 课表字段', () {
      final session = Session.fromZhengfang({
        'kcmc': '高等数学(上)',
        'xm': '张老师',
        'cdmc': '恕园7-201',
        'xqj': '3',
        'jcs': '1-2',
        'zcd': '1-16周(单)',
        'jxb_id': 'JXB001',
      });
      expect(session.name, '高等数学（上）');
      expect(session.teacher, '张老师');
      expect(session.location, '恕园7-201');
      expect(session.dayOfWeek, 3);
      expect(session.time, [1, 2]);
      expect(session.oddWeek, isTrue);
      expect(session.evenWeek, isFalse);
      expect(session.firstHalf, isTrue);
      expect(session.secondHalf, isTrue);
      expect(session.confirmed, isTrue);
    });

    test('Grade.fromZhengfang 与 ExamDto.fromZhengfang 正确合成学期 ID', () {
      final grade = Grade.fromZhengfang({
        'xnm': '2024',
        'xqm': '3',
        'kch': 'MATH101',
        'jxb_id': '01',
        'kcmc': '高等数学',
        'xf': '4.0',
        'cj': '92',
        'jd': '4.2',
        'kcxzmc': '专业必修课',
      });
      expect(grade.semesterId, '2024-2025-1');
      expect(grade.hundredPoint, 92);
      expect(grade.major, isTrue);

      final examDto = ExamDto.fromZhengfang({
        'xnm': '2024',
        'xqm': '12',
        'kch': 'CS201',
        'jxb_id': '02',
        'kcmc': '数据结构',
        'xf': '3.5',
        'kssj': '2025-06-20(08:30-10:30)',
        'cdmc': '勤园12-302',
        'zwh': '18',
      });
      expect(examDto.semesterId, '2024-2025-2');
      expect(examDto.exams, hasLength(1));
      expect(examDto.exams.single.location, '勤园12-302');
      expect(examDto.exams.single.seat, '18');
    });
  });
}

typedef _UriMatcher = bool Function(Uri uri);

class _ExpectedExchange {
  final String method;
  final _UriMatcher matcher;
  final String description;
  final HttpClientResponse response;

  _ExpectedExchange(
      this.method, this.matcher, this.description, this.response);
}

class _ScriptedHttpClient implements HttpClient {
  final Queue<_ExpectedExchange> _pending = Queue<_ExpectedExchange>();
  final List<_ScriptedRequest> requests = <_ScriptedRequest>[];

  void expectGet(Uri uri, HttpClientResponse response) {
    _pending.add(_ExpectedExchange('GET', (u) => u == uri, 'GET $uri', response));
  }

  void expectGetMatching(_UriMatcher matcher, HttpClientResponse response) {
    _pending.add(_ExpectedExchange('GET', matcher, 'GET <matched>', response));
  }

  void expectPost(Uri uri, HttpClientResponse response) {
    _pending
        .add(_ExpectedExchange('POST', (u) => u == uri, 'POST $uri', response));
  }

  Future<HttpClientRequest> _open(String method, Uri uri) async {
    if (_pending.isEmpty) {
      throw StateError('Unexpected HTTP request: $method $uri');
    }
    final expected = _pending.removeFirst();
    if (expected.method != method || !expected.matcher(uri)) {
      throw StateError(
        'Unexpected HTTP request: $method $uri; expected ${expected.description}',
      );
    }
    final req = _ScriptedRequest(method, uri, expected.response);
    requests.add(req);
    return req;
  }

  @override
  Future<HttpClientRequest> getUrl(Uri url) => _open('GET', url);

  @override
  Future<HttpClientRequest> postUrl(Uri url) => _open('POST', url);

  @override
  void close({bool force = false}) {}

  @override
  dynamic noSuchMethod(Invocation invocation) =>
      throw UnsupportedError('Unexpected HttpClient call: $invocation');
}

class _ScriptedRequest implements HttpClientRequest {
  @override
  final String method;
  @override
  final Uri uri;
  final HttpClientResponse _response;
  @override
  final List<Cookie> cookies = <Cookie>[];
  @override
  final _TestHttpHeaders headers = _TestHttpHeaders();
  final List<int> body = <int>[];

  bool _followRedirects = true;
  int _contentLength = -1;

  _ScriptedRequest(this.method, this.uri, this._response);

  @override
  bool get followRedirects => _followRedirects;

  @override
  set followRedirects(bool value) => _followRedirects = value;

  @override
  int get contentLength => _contentLength;

  @override
  set contentLength(int value) => _contentLength = value;

  @override
  void add(List<int> data) => body.addAll(data);

  @override
  Future<HttpClientResponse> close() async => _response;

  @override
  dynamic noSuchMethod(Invocation invocation) =>
      throw UnsupportedError('Unexpected HttpClientRequest call: $invocation');
}

class _ScriptedResponse extends StreamView<List<int>>
    implements HttpClientResponse {
  @override
  final int statusCode;
  @override
  final HttpHeaders headers;
  @override
  final List<Cookie> cookies;
  final int _bodyLength;

  _ScriptedResponse({
    required this.statusCode,
    Map<String, String> headers = const {},
    List<Cookie> cookies = const [],
    String body = '',
  })  : headers = _TestHttpHeaders(headers),
        cookies = List<Cookie>.from(cookies),
        _bodyLength = utf8.encode(body).length,
        super(Stream<List<int>>.fromIterable([utf8.encode(body)]));

  @override
  int get contentLength => _bodyLength;

  @override
  bool get isRedirect =>
      statusCode == HttpStatus.movedPermanently ||
      statusCode == HttpStatus.found ||
      statusCode == HttpStatus.seeOther ||
      statusCode == HttpStatus.temporaryRedirect ||
      statusCode == HttpStatus.permanentRedirect;

  @override
  HttpClientResponseCompressionState get compressionState =>
      HttpClientResponseCompressionState.notCompressed;

  @override
  dynamic noSuchMethod(Invocation invocation) =>
      throw UnsupportedError('Unexpected HttpClientResponse call: $invocation');
}

class _TestHttpHeaders implements HttpHeaders {
  final Map<String, List<String>> _values = <String, List<String>>{};
  ContentType? _contentType;

  _TestHttpHeaders([Map<String, String> initial = const {}]) {
    for (final entry in initial.entries) {
      set(entry.key, entry.value);
    }
  }

  @override
  ContentType? get contentType => _contentType;

  @override
  set contentType(ContentType? value) {
    _contentType = value;
    if (value == null) {
      _values.remove(HttpHeaders.contentTypeHeader);
    } else {
      _values[HttpHeaders.contentTypeHeader] = <String>[value.toString()];
    }
  }

  @override
  List<String>? operator [](String name) {
    final values = _values[name.toLowerCase()];
    return values == null ? null : List<String>.from(values);
  }

  @override
  String? value(String name) {
    final values = _values[name.toLowerCase()];
    if (values == null || values.isEmpty) return null;
    if (values.length > 1) {
      throw HttpException('More than one value for header $name');
    }
    return values.single;
  }

  @override
  void add(String name, Object value, {bool preserveHeaderCase = false}) {
    final key = name.toLowerCase();
    final additions = value is Iterable
        ? value.map((item) => item.toString())
        : <String>[value.toString()];
    _values.putIfAbsent(key, () => <String>[]).addAll(additions);
    if (key == HttpHeaders.contentTypeHeader) {
      _contentType = ContentType.parse(_values[key]!.last);
    }
  }

  @override
  void set(String name, Object value, {bool preserveHeaderCase = false}) {
    final key = name.toLowerCase();
    final values = value is Iterable
        ? value.map((item) => item.toString()).toList()
        : <String>[value.toString()];
    _values[key] = values;
    if (key == HttpHeaders.contentTypeHeader) {
      _contentType = ContentType.parse(values.single);
    }
  }

  @override
  dynamic noSuchMethod(Invocation invocation) =>
      throw UnsupportedError('Unexpected HttpHeaders call: $invocation');
}
