import 'dart:async';

import 'package:celechron/http/hznuServices/hznu_network_probe.dart';
import 'package:celechron/http/zjuServices/exceptions.dart';
import 'package:celechron/mod/login_criteria.dart';
import 'package:celechron/model/scholar.dart';
import 'package:celechron/utils/platform_features.dart';
import 'package:flutter/cupertino.dart';
import 'package:get/get.dart';

import '../../worker/ecard_widget_messenger.dart';
import 'option_controller.dart';

class LoginForm extends StatefulWidget {
  const LoginForm({super.key});

  @override
  State<LoginForm> createState() => _LoginFormState();
}

class _LoginFormState extends State<LoginForm> with WidgetsBindingObserver {
  final TextEditingController _usernameController = TextEditingController();
  final TextEditingController _passwordController = TextEditingController();
  final OptionController _optionController =
      Get.find<OptionController>(tag: 'optionController');

  bool _buttonPressed = false;
  bool _obscurePassword = true;
  int _probeEpoch = 0;
  JwxtNetworkProbeResult _networkProbe = const JwxtNetworkProbeResult(
    JwxtNetworkState.checking,
    '正在检测杭师大教务网络环境…',
  );

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    unawaited(_probeNetwork());
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    _usernameController.dispose();
    _passwordController.dispose();
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    // 用户切去 aTrust 连接 VPN 后返回应用时自动复检网络环境
    if (state == AppLifecycleState.resumed) {
      unawaited(_probeNetwork());
    }
  }

  Future<void> _probeNetwork() async {
    final epoch = ++_probeEpoch;
    if (mounted) {
      setState(() {
        _networkProbe = const JwxtNetworkProbeResult(
          JwxtNetworkState.checking,
          '正在检测杭师大教务网络环境…',
        );
      });
    }
    final result = await HznuNetworkProbe.probeJwxt();
    if (!mounted || epoch != _probeEpoch) return;
    setState(() => _networkProbe = result);
  }

  Future<void> _openAtrust() async {
    final ok = await HznuNetworkProbe.launchAtrust();
    if (!ok && mounted) {
      await showCupertinoDialog<void>(
        context: context,
        builder: (dialogContext) => CupertinoAlertDialog(
          title: const Text('无法打开 aTrust'),
          content: const Text(
            '未检测到已安装的深信服 aTrust 客户端，请先在应用商店或浏览器访问 https://atrust.hznu.edu.cn 安装并登录。',
          ),
          actions: [
            CupertinoDialogAction(
              child: const Text('知道了'),
              onPressed: () => Navigator.of(dialogContext).pop(),
            ),
          ],
        ),
      );
    }
  }

  Widget _buildNetworkStatusBanner(BuildContext context) {
    final state = _networkProbe.state;
    if (state == JwxtNetworkState.checking) {
      return Padding(
        padding: const EdgeInsets.only(bottom: 12),
        child: Row(
          children: [
            const CupertinoActivityIndicator(radius: 7),
            const SizedBox(width: 8),
            Expanded(
              child: Text(
                _networkProbe.summary,
                style: TextStyle(
                  fontSize: 12,
                  color: CupertinoDynamicColor.resolve(
                    CupertinoColors.secondaryLabel,
                    context,
                  ),
                ),
              ),
            ),
          ],
        ),
      );
    }

    final isReady = state == JwxtNetworkState.campusReady;
    final accentColor = CupertinoDynamicColor.resolve(
      isReady ? CupertinoColors.systemGreen : CupertinoColors.systemOrange,
      context,
    );
    final bgColor = accentColor.withValues(alpha: 0.12);

    return Container(
      margin: const EdgeInsets.only(bottom: 12),
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
      decoration: BoxDecoration(
        color: bgColor,
        borderRadius: BorderRadius.circular(10),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Padding(
                padding: const EdgeInsets.only(top: 1),
                child: Icon(
                  isReady
                      ? CupertinoIcons.checkmark_circle_fill
                      : CupertinoIcons.exclamationmark_triangle_fill,
                  size: 16,
                  color: accentColor,
                ),
              ),
              const SizedBox(width: 8),
              Expanded(
                child: Text(
                  _networkProbe.summary,
                  style: TextStyle(
                    fontSize: 13,
                    height: 1.35,
                    color: CupertinoDynamicColor.resolve(
                      CupertinoColors.label,
                      context,
                    ),
                  ),
                ),
              ),
            ],
          ),
          if (_networkProbe.needsAction) ...[
            const SizedBox(height: 8),
            Row(
              children: [
                CupertinoButton(
                  padding:
                      const EdgeInsets.symmetric(horizontal: 12, vertical: 5),
                  minimumSize: Size.zero,
                  color: accentColor,
                  borderRadius: BorderRadius.circular(8),
                  onPressed: _openAtrust,
                  child: const Text(
                    '打开 aTrust',
                    style: TextStyle(
                      fontSize: 13,
                      color: CupertinoColors.white,
                      fontWeight: FontWeight.w500,
                    ),
                  ),
                ),
                const SizedBox(width: 10),
                CupertinoButton(
                  padding:
                      const EdgeInsets.symmetric(horizontal: 8, vertical: 5),
                  minimumSize: Size.zero,
                  onPressed: _probeNetwork,
                  child: Text(
                    '重新检测',
                    style: TextStyle(
                      fontSize: 13,
                      color: CupertinoDynamicColor.resolve(
                        CupertinoColors.activeBlue,
                        context,
                      ),
                    ),
                  ),
                ),
              ],
            ),
          ],
        ],
      ),
    );
  }

  Future<void> _showLoginErrorDialog(List<String?> messages) async {
    final nonEmpty = messages
        .whereType<String>()
        .where((e) => e.trim().isNotEmpty)
        .toList();
    final shortSummary = nonEmpty.map(shortErrorText).join('\n').trim();
    final detailSummary = nonEmpty.map(detailedErrorText).join('\n\n').trim();
    final hasExtraDetail =
        detailSummary.isNotEmpty && detailSummary != shortSummary;

    if (!mounted) return;
    await showCupertinoDialog<void>(
      context: context,
      builder: (dialogContext) {
        return CupertinoAlertDialog(
          title: const Text('登录失败'),
          content: Text(
            shortSummary.isEmpty ? '统一身份认证失败，请稍后重试。' : shortSummary,
          ),
          actions: [
            if (hasExtraDetail)
              CupertinoDialogAction(
                child: const Text('查看详情'),
                onPressed: () {
                  Navigator.of(dialogContext).pop();
                  if (!mounted) return;
                  showCupertinoDialog<void>(
                    context: context,
                    builder: (detailContext) => CupertinoAlertDialog(
                      title: const Text('登录详情'),
                      content: Text(detailSummary),
                      actions: [
                        CupertinoDialogAction(
                          child: const Text('确定'),
                          onPressed: () => Navigator.of(detailContext).pop(),
                        ),
                      ],
                    ),
                  );
                },
              ),
            CupertinoDialogAction(
              child: const Text('确定'),
              onPressed: () => Navigator.of(dialogContext).pop(),
            ),
          ],
        );
      },
    );
  }

  Future<void> _handleSubmit() async {
    if (_buttonPressed) return;
    setState(() => _buttonPressed = true);

    final scholar = Get.find<Rx<Scholar>>(tag: 'scholar');
    final trimmedUsername = _usernameController.text.trim();
    // 与杭师大官网 utils.js 保持一致，去除密码首尾意外复制的空格或换行
    final trimmedPassword = _passwordController.text.trim();

    scholar.update((val) {
      val!.username = trimmedUsername;
      val.password = trimmedPassword;
    });

    try {
      final val = scholar.value;
      final value = await val.login();
      // ===== MOD: 判据只看统一身份认证（见 LoginCriteria）=====
      // 身份通过就进 App，子站（如校外 aTrust 拦截教务网）失败只做提示。
      if (LoginCriteria.succeeded(value)) {
        await val.refresh(onPartialUpdate: scholar.refresh);
        scholar.refresh();
        _optionController.pushOnGradeChange =
            PlatformFeatures.hasBackgroundRefresh;
        final rootContext =
            mounted ? Navigator.of(context, rootNavigator: true).context : null;
        if (mounted) {
          Navigator.of(context).pop();
        }
        final hint = LoginCriteria.degradedHint(value);
        if (hint.isNotEmpty && rootContext != null && rootContext.mounted) {
          final rawIssues = LoginCriteria.issues(value)
              .map(shortErrorText)
              .join('\n')
              .trim();
          final content = rawIssues.isEmpty ? hint : '$hint\n\n$rawIssues';
          final needsAtrust = HznuNetworkProbe.hasAtrustMessage(value);
          showCupertinoDialog<void>(
            context: rootContext,
            builder: (dialogContext) => CupertinoAlertDialog(
              title: const Text('部分模块暂不可用'),
              content: Text(content),
              actions: [
                if (needsAtrust)
                  CupertinoDialogAction(
                    isDefaultAction: true,
                    child: const Text('打开 aTrust'),
                    onPressed: () {
                      Navigator.of(dialogContext).pop();
                      unawaited(HznuNetworkProbe.launchAtrust());
                    },
                  ),
                CupertinoDialogAction(
                  child: const Text('知道了'),
                  onPressed: () => Navigator.of(dialogContext).pop(),
                ),
              ],
            ),
          );
        }
      } else {
        await _showLoginErrorDialog(value);
      }
      await ECardWidgetMessenger.update();
    } finally {
      if (mounted) {
        setState(() => _buttonPressed = false);
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final brightness = CupertinoTheme.of(context).brightness ??
        MediaQuery.of(context).platformBrightness;

    return Container(
      decoration: BoxDecoration(
        borderRadius: BorderRadius.circular(10),
        color: CupertinoDynamicColor.resolve(
          CupertinoColors.systemGroupedBackground,
          context,
        ),
      ),
      padding: EdgeInsets.only(
        bottom: MediaQuery.of(context).viewInsets.bottom,
        left: 6,
        right: 6,
      ),
      child: SafeArea(
        top: false,
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Container(
              padding: const EdgeInsets.only(
                left: 16,
                right: 16,
                bottom: 8,
                top: 16,
              ),
              child: Text(
                '杭州师范大学统一身份认证',
                style: CupertinoTheme.of(context).textTheme.navTitleTextStyle,
              ),
            ),
            Container(
              padding: const EdgeInsets.all(8),
              child: Column(
                children: [
                  _buildNetworkStatusBanner(context),
                  SizedBox(
                    height: 48,
                    child: CupertinoTextField(
                      controller: _usernameController,
                      keyboardType: TextInputType.text,
                      textInputAction: TextInputAction.next,
                      autocorrect: false,
                      enableSuggestions: false,
                      textCapitalization: TextCapitalization.none,
                      prefix: Container(
                        padding: const EdgeInsets.only(left: 12),
                        child: Text(
                          '学号',
                          style: CupertinoTheme.of(context).textTheme.textStyle,
                        ),
                      ),
                      padding: const EdgeInsets.symmetric(horizontal: 12),
                      decoration: BoxDecoration(
                        color: brightness == Brightness.light
                            ? CupertinoColors.systemBackground
                            : CupertinoColors.secondarySystemBackground,
                        borderRadius: BorderRadius.circular(10),
                      ),
                    ),
                  ),
                  const SizedBox(height: 16),
                  SizedBox(
                    height: 48,
                    child: CupertinoTextField(
                      controller: _passwordController,
                      keyboardType: TextInputType.visiblePassword,
                      textInputAction: TextInputAction.done,
                      obscureText: _obscurePassword,
                      autocorrect: false,
                      enableSuggestions: false,
                      textCapitalization: TextCapitalization.none,
                      onSubmitted: (_) => _handleSubmit(),
                      prefix: Container(
                        padding: const EdgeInsets.only(left: 12),
                        child: Text(
                          '密码',
                          style: CupertinoTheme.of(context).textTheme.textStyle,
                        ),
                      ),
                      suffix: CupertinoButton(
                        padding: const EdgeInsets.symmetric(horizontal: 10),
                        minimumSize: Size.zero,
                        onPressed: () => setState(
                          () => _obscurePassword = !_obscurePassword,
                        ),
                        child: Icon(
                          _obscurePassword
                              ? CupertinoIcons.eye
                              : CupertinoIcons.eye_slash,
                          size: 20,
                          color: CupertinoColors.secondaryLabel,
                        ),
                      ),
                      padding: const EdgeInsets.symmetric(horizontal: 12),
                      decoration: BoxDecoration(
                        color: brightness == Brightness.light
                            ? CupertinoColors.systemBackground
                            : CupertinoColors.secondarySystemBackground,
                        borderRadius: BorderRadius.circular(10),
                      ),
                    ),
                  ),
                  const SizedBox(height: 16),
                  CupertinoButton(
                    onPressed: _buttonPressed ? null : _handleSubmit,
                    color: _buttonPressed
                        ? CupertinoColors.inactiveGray
                        : CupertinoColors.activeBlue,
                    child: SizedBox(
                      height: 24,
                      width: 60,
                      child: Center(
                        child: _buttonPressed
                            ? const CupertinoActivityIndicator()
                            : const Text(
                                '登录',
                                style: TextStyle(color: CupertinoColors.white),
                              ),
                      ),
                    ),
                  ),
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }
}
