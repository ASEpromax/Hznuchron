import 'package:celechron/utils/platform_features.dart';
import 'package:celechron/mod/login_criteria.dart';
import 'package:flutter/cupertino.dart';
import 'package:get/get.dart';
import 'package:celechron/model/scholar.dart';

import '../../worker/ecard_widget_messenger.dart';
import 'option_controller.dart';

class LoginForm extends StatelessWidget {
  final TextEditingController usernameController = TextEditingController();
  final TextEditingController passwordController = TextEditingController();
  final _optionController = Get.find<OptionController>(tag: 'optionController');
  final buttonPressed = false.obs;
  final obscurePassword = true.obs;

  LoginForm({super.key});

  @override
  Widget build(BuildContext context) {
    var brightness = CupertinoTheme.of(context).brightness ??
        MediaQuery.of(context).platformBrightness;

    return Container(
        decoration: BoxDecoration(
            borderRadius: BorderRadius.circular(10),
            color: CupertinoDynamicColor.resolve(
                CupertinoColors.systemGroupedBackground, context)),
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
                    left: 16, right: 16, bottom: 8, top: 16),
                child: Text(
                  '杭州师范大学统一身份认证',
                  style: CupertinoTheme.of(context).textTheme.navTitleTextStyle,
                ),
              ),
              Container(
                padding: const EdgeInsets.all(8),
                child: Column(
                  children: [
                    SizedBox(
                        height: 48,
                        child: CupertinoTextField(
                          controller: usernameController,
                          keyboardType: TextInputType.text,
                          autocorrect: false,
                          enableSuggestions: false,
                          textCapitalization: TextCapitalization.none,
                          prefix: Container(
                              padding: const EdgeInsets.only(left: 12),
                              child: Text('学号',
                                  style: CupertinoTheme.of(context)
                                      .textTheme
                                      .textStyle)),
                          padding: const EdgeInsets.symmetric(horizontal: 12),
                          decoration: BoxDecoration(
                            color: brightness == Brightness.light
                                ? CupertinoColors.systemBackground
                                : CupertinoColors.secondarySystemBackground,
                            borderRadius: BorderRadius.circular(10),
                          ),
                        )),
                    const SizedBox(height: 16),
                    SizedBox(
                        height: 48,
                        child: Obx(() => CupertinoTextField(
                              controller: passwordController,
                              obscureText: obscurePassword.value,
                              autocorrect: false,
                              enableSuggestions: false,
                              textCapitalization: TextCapitalization.none,
                              prefix: Container(
                                padding: const EdgeInsets.only(left: 12),
                                child: Text('密码',
                                    style: CupertinoTheme.of(context)
                                        .textTheme
                                        .textStyle),
                              ),
                              suffix: CupertinoButton(
                                padding:
                                    const EdgeInsets.symmetric(horizontal: 10),
                                minimumSize: Size.zero,
                                onPressed: () => obscurePassword.value =
                                    !obscurePassword.value,
                                child: Icon(
                                  obscurePassword.value
                                      ? CupertinoIcons.eye
                                      : CupertinoIcons.eye_slash,
                                  size: 20,
                                  color: CupertinoColors.secondaryLabel,
                                ),
                              ),
                              padding:
                                  const EdgeInsets.symmetric(horizontal: 12),
                              decoration: BoxDecoration(
                                color: brightness == Brightness.light
                                    ? CupertinoColors.systemBackground
                                    : CupertinoColors.secondarySystemBackground,
                                borderRadius: BorderRadius.circular(10),
                              ),
                            ))),
                    const SizedBox(height: 16),
                    Obx(() => CupertinoButton(
                        onPressed: buttonPressed.value
                            ? null
                            : () async {
                                buttonPressed.value = true;
                                var scholar =
                                    Get.find<Rx<Scholar>>(tag: 'scholar');
                                final trimmedUsername =
                                    usernameController.text.trim();
                                final rawPassword = passwordController.text;
                                scholar.update((val) {
                                  val!.username = trimmedUsername;
                                  val.password = rawPassword;
                                });
                                try {
                                  final val = scholar.value;
                                  final value = await val.login();
                                  // ===== MOD: 判据只看统一身份认证（见 LoginCriteria）=====
                                  // 身份通过就进 App，子站（如校外 aTrust 拦截教务网）失败只做提示。
                                  if (LoginCriteria.succeeded(value)) {
                                    await val.refresh(
                                        onPartialUpdate: scholar.refresh);
                                    scholar.refresh();
                                    _optionController.pushOnGradeChange =
                                        PlatformFeatures.hasBackgroundRefresh;
                                    if (context.mounted) {
                                      Navigator.of(context).pop();
                                    }
                                    final hint =
                                        LoginCriteria.degradedHint(value);
                                    if (hint.isNotEmpty && context.mounted) {
                                      showCupertinoDialog(
                                          context: context,
                                          builder: (context) =>
                                              CupertinoAlertDialog(
                                                title: const Text('部分模块暂不可用'),
                                                content: Text(hint),
                                                actions: [
                                                  CupertinoDialogAction(
                                                    child: const Text('知道了'),
                                                    onPressed: () =>
                                                        Navigator.of(context)
                                                            .pop(),
                                                  ),
                                                ],
                                              ));
                                    }
                                  } else {
                                    if (!context.mounted) return;
                                    showCupertinoDialog(
                                        context: context,
                                        builder: (context) {
                                          return CupertinoAlertDialog(
                                            title: const Text('登录失败'),
                                            content: Text(value
                                                .where((e) => e != null)
                                                .fold('', (p, v) => '$p\n$v')
                                                .trim()),
                                            actions: [
                                              CupertinoDialogAction(
                                                child: const Text('确定'),
                                                onPressed: () async {
                                                  Navigator.of(context).pop();
                                                },
                                              )
                                            ],
                                          );
                                        });
                                  }
                                  await ECardWidgetMessenger.update();
                                } finally {
                                  buttonPressed.value = false;
                                }
                              },
                        color: buttonPressed.value
                            ? CupertinoColors.inactiveGray
                            : CupertinoColors.activeBlue,
                        child: SizedBox(
                          height: 24,
                          width: 60,
                          child: Center(
                              child: buttonPressed.value
                                  ? const CupertinoActivityIndicator()
                                  : const Text('登录',
                                      style: TextStyle(
                                          color: CupertinoColors.white))),
                        ))),
                  ],
                ),
              ),
            ],
          ),
        ));
  }
}
