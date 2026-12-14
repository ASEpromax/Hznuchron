import 'dart:async';

import 'package:celechron/utils/global.dart';
import 'package:flutter/cupertino.dart';

class ReAuthMethodOption {
  final String type;
  final String label;
  final bool requiresSendButton;

  const ReAuthMethodOption({
    required this.type,
    required this.label,
    required this.requiresSendButton,
  });
}

class ReAuthSendResult {
  final bool ok;
  final String message;
  final int cooldownSeconds;

  const ReAuthSendResult({
    required this.ok,
    required this.message,
    this.cooldownSeconds = 0,
  });
}

/// 杭州师范大学统一身份认证二次安全验证（reAuthCheck）原生弹窗。
/// 支持手机短信/邮箱/企业微信/钉钉等动态码获取与倒计时、OTP 令牌输入、
/// 多验证方式切换，以及「信任此设备（skipTmpReAuth）」选项。
class ReAuthCodePortal {
  ReAuthCodePortal._();

  static Future<bool> show({
    required String initialType,
    required List<ReAuthMethodOption> methods,
    required Future<ReAuthSendResult> Function(String reAuthType) onSendCode,
    required Future<String?> Function(
      String reAuthType,
      String code,
      bool trustDevice,
    ) onSubmit,
    Future<String?> Function(String targetType)? onSwitchMethod,
    bool showTrustOption = true,
    String? description,
  }) async {
    final context = navigatorKey.currentContext;
    if (context == null) return false;

    final result = await showCupertinoModalPopup<bool>(
      context: context,
      barrierDismissible: false,
      builder: (_) => _ReAuthCodeSheet(
        initialType: initialType,
        methods: methods,
        onSendCode: onSendCode,
        onSubmit: onSubmit,
        onSwitchMethod: onSwitchMethod,
        showTrustOption: showTrustOption,
        description: description,
      ),
    );
    return result == true;
  }
}

class _ReAuthCodeSheet extends StatefulWidget {
  final String initialType;
  final List<ReAuthMethodOption> methods;
  final Future<ReAuthSendResult> Function(String reAuthType) onSendCode;
  final Future<String?> Function(
    String reAuthType,
    String code,
    bool trustDevice,
  ) onSubmit;
  final Future<String?> Function(String targetType)? onSwitchMethod;
  final bool showTrustOption;
  final String? description;

  const _ReAuthCodeSheet({
    required this.initialType,
    required this.methods,
    required this.onSendCode,
    required this.onSubmit,
    this.onSwitchMethod,
    required this.showTrustOption,
    this.description,
  });

  @override
  State<_ReAuthCodeSheet> createState() => _ReAuthCodeSheetState();
}

class _ReAuthCodeSheetState extends State<_ReAuthCodeSheet> {
  final TextEditingController _codeController = TextEditingController();
  late String _activeType;
  bool _trustDevice = true;
  bool _sending = false;
  bool _submitting = false;
  bool _switching = false;
  int _cooldown = 0;
  Timer? _countdownTimer;
  String? _statusMessage;
  bool _statusIsError = false;

  @override
  void initState() {
    super.initState();
    _activeType = widget.initialType;
  }

  @override
  void dispose() {
    _countdownTimer?.cancel();
    _codeController.dispose();
    super.dispose();
  }

  ReAuthMethodOption get _currentMethod {
    for (final m in widget.methods) {
      if (m.type == _activeType) return m;
    }
    return widget.methods.isNotEmpty
        ? widget.methods.first
        : ReAuthMethodOption(
            type: _activeType,
            label: _activeType == '10' ? 'OTP 动态令牌' : '安全验证码',
            requiresSendButton: _activeType != '10',
          );
  }

  void _startCooldown(int seconds) {
    _countdownTimer?.cancel();
    if (seconds <= 0) {
      if (mounted) setState(() => _cooldown = 0);
      return;
    }
    setState(() => _cooldown = seconds);
    _countdownTimer = Timer.periodic(const Duration(seconds: 1), (timer) {
      if (!mounted) {
        timer.cancel();
        return;
      }
      if (_cooldown <= 1) {
        timer.cancel();
        setState(() => _cooldown = 0);
      } else {
        setState(() => _cooldown--);
      }
    });
  }

  Future<void> _handleSendCode() async {
    if (_sending || _cooldown > 0 || _submitting || _switching) return;
    setState(() {
      _sending = true;
      _statusMessage = null;
      _statusIsError = false;
    });
    try {
      final res = await widget.onSendCode(_activeType);
      if (!mounted) return;
      setState(() {
        _statusMessage = res.message.isNotEmpty
            ? res.message
            : (res.ok ? '验证码已发送，请注意查收' : '验证码发送失败，请稍后重试');
        _statusIsError = !res.ok;
      });
      if (res.cooldownSeconds > 0) {
        _startCooldown(res.cooldownSeconds);
      } else if (res.ok) {
        _startCooldown(60);
      }
    } on Object catch (e) {
      if (!mounted) return;
      setState(() {
        _statusMessage = '发送验证码异常：$e';
        _statusIsError = true;
      });
    } finally {
      if (mounted) setState(() => _sending = false);
    }
  }

  Future<void> _handleSwitchMethod(String targetType) async {
    if (targetType == _activeType || _switching || _submitting) return;
    if (widget.onSwitchMethod == null) return;
    setState(() {
      _switching = true;
      _statusMessage = null;
      _statusIsError = false;
    });
    try {
      final err = await widget.onSwitchMethod!(targetType);
      if (!mounted) return;
      if (err != null && err.isNotEmpty) {
        setState(() {
          _statusMessage = err;
          _statusIsError = true;
        });
      } else {
        _countdownTimer?.cancel();
        _codeController.clear();
        setState(() {
          _activeType = targetType;
          _cooldown = 0;
          _statusMessage = null;
          _statusIsError = false;
        });
      }
    } on Object catch (e) {
      if (!mounted) return;
      setState(() {
        _statusMessage = '切换验证方式失败：$e';
        _statusIsError = true;
      });
    } finally {
      if (mounted) setState(() => _switching = false);
    }
  }

  Future<void> _handleSubmit() async {
    if (_submitting || _switching) return;
    final code = _codeController.text.trim();
    if (code.isEmpty) {
      setState(() {
        _statusMessage = '请先输入验证码';
        _statusIsError = true;
      });
      return;
    }
    setState(() {
      _submitting = true;
      _statusMessage = null;
      _statusIsError = false;
    });
    try {
      final err = await widget.onSubmit(_activeType, code, _trustDevice);
      if (!mounted) return;
      if (err == null || err.isEmpty) {
        Navigator.of(context).pop(true);
      } else {
        setState(() {
          _statusMessage = err;
          _statusIsError = true;
        });
      }
    } on Object catch (e) {
      if (!mounted) return;
      setState(() {
        _statusMessage = '提交验证失败：$e';
        _statusIsError = true;
      });
    } finally {
      if (mounted) setState(() => _submitting = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final method = _currentMethod;
    final labelColor =
        CupertinoDynamicColor.resolve(CupertinoColors.label, context);
    final secondaryColor =
        CupertinoDynamicColor.resolve(CupertinoColors.secondaryLabel, context);
    final activeBlue =
        CupertinoDynamicColor.resolve(CupertinoColors.activeBlue, context);
    final errorRed =
        CupertinoDynamicColor.resolve(CupertinoColors.systemRed, context);
    final okGreen =
        CupertinoDynamicColor.resolve(CupertinoColors.systemGreen, context);

    return CupertinoPopupSurface(
      child: Container(
        color: CupertinoColors.systemBackground.resolveFrom(context),
        width: double.infinity,
        padding: EdgeInsets.only(
          left: 20,
          right: 20,
          top: 20,
          bottom: MediaQuery.of(context).viewInsets.bottom + 28,
        ),
        child: SafeArea(
          top: false,
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Text(
                '杭师大统一认证 · 二次安全验证',
                textAlign: TextAlign.center,
                style: TextStyle(
                  fontSize: 17,
                  fontWeight: FontWeight.bold,
                  color: labelColor,
                ),
              ),
              const SizedBox(height: 6),
              Text(
                widget.description?.isNotEmpty == true
                    ? widget.description!
                    : '学校认证中心要求验证当前设备身份（${method.label}）',
                textAlign: TextAlign.center,
                style: TextStyle(fontSize: 13, color: secondaryColor),
              ),
              if (widget.methods.length > 1 && widget.onSwitchMethod != null) ...[
                const SizedBox(height: 12),
                Wrap(
                  alignment: WrapAlignment.center,
                  spacing: 8,
                  runSpacing: 6,
                  children: widget.methods.map((m) {
                    final selected = m.type == _activeType;
                    return CupertinoButton(
                      padding: const EdgeInsets.symmetric(
                          horizontal: 10, vertical: 5),
                      minimumSize: Size.zero,
                      color: selected
                          ? activeBlue
                          : CupertinoColors.quaternarySystemFill
                              .resolveFrom(context),
                      borderRadius: BorderRadius.circular(14),
                      onPressed:
                          _switching ? null : () => _handleSwitchMethod(m.type),
                      child: Text(
                        m.label,
                        style: TextStyle(
                          fontSize: 12,
                          color: selected ? CupertinoColors.white : labelColor,
                        ),
                      ),
                    );
                  }).toList(),
                ),
              ],
              const SizedBox(height: 16),
              Row(
                children: [
                  Expanded(
                    child: CupertinoTextField(
                      controller: _codeController,
                      placeholder: method.type == '10'
                          ? '请输入 6 位 OTP 动态口令'
                          : '请输入${method.label}',
                      keyboardType: TextInputType.number,
                      textInputAction: TextInputAction.done,
                      autofocus: true,
                      onSubmitted: (_) => _handleSubmit(),
                      padding: const EdgeInsets.symmetric(
                        vertical: 12,
                        horizontal: 12,
                      ),
                      decoration: BoxDecoration(
                        color: CupertinoColors.quaternarySystemFill
                            .resolveFrom(context),
                        borderRadius: BorderRadius.circular(8),
                      ),
                    ),
                  ),
                  if (method.requiresSendButton) ...[
                    const SizedBox(width: 10),
                    CupertinoButton(
                      padding: const EdgeInsets.symmetric(
                        horizontal: 14,
                        vertical: 11,
                      ),
                      minimumSize: Size.zero,
                      color: (_sending || _cooldown > 0)
                          ? CupertinoColors.inactiveGray
                          : activeBlue,
                      borderRadius: BorderRadius.circular(8),
                      onPressed:
                          (_sending || _cooldown > 0) ? null : _handleSendCode,
                      child: _sending
                          ? const CupertinoActivityIndicator(
                              color: CupertinoColors.white,
                              radius: 8,
                            )
                          : Text(
                              _cooldown > 0 ? '${_cooldown}s' : '获取验证码',
                              style: const TextStyle(
                                fontSize: 14,
                                color: CupertinoColors.white,
                              ),
                            ),
                    ),
                  ],
                ],
              ),
              if (_statusMessage != null && _statusMessage!.isNotEmpty) ...[
                const SizedBox(height: 8),
                Text(
                  _statusMessage!,
                  style: TextStyle(
                    fontSize: 12,
                    color: _statusIsError ? errorRed : okGreen,
                  ),
                ),
              ],
              if (widget.showTrustOption) ...[
                const SizedBox(height: 12),
                Row(
                  children: [
                    Expanded(
                      child: Text(
                        '信任此设备（后续刷新免重复验证）',
                        style: TextStyle(fontSize: 13, color: secondaryColor),
                      ),
                    ),
                    CupertinoSwitch(
                      value: _trustDevice,
                      onChanged: (v) => setState(() => _trustDevice = v),
                    ),
                  ],
                ),
              ],
              const SizedBox(height: 16),
              Row(
                children: [
                  Expanded(
                    child: CupertinoButton(
                      onPressed: _submitting
                          ? null
                          : () => Navigator.of(context).pop(false),
                      child: const Text('取消'),
                    ),
                  ),
                  const SizedBox(width: 12),
                  Expanded(
                    child: CupertinoButton.filled(
                      padding: const EdgeInsets.symmetric(vertical: 12),
                      onPressed: _submitting ? null : _handleSubmit,
                      child: _submitting
                          ? const CupertinoActivityIndicator(
                              color: CupertinoColors.white,
                            )
                          : const Text('确认验证'),
                    ),
                  ),
                ],
              ),
            ],
          ),
        ),
      ),
    );
  }
}
