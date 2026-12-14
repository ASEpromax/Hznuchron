import 'dart:io';

import 'package:celechron/utils/platform_features.dart';
import 'package:flutter/services.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';

import '../utils/utils.dart';

class ECardWidgetMessenger {
  static Future<void> update() async {
    var secureStorage = const FlutterSecureStorage();
    var username = await secureStorage.read(
        key: 'username', iOptions: secureStorageIOSOptions);
    var password = await secureStorage.read(
        key: 'password', iOptions: secureStorageIOSOptions);
    if (username == null || password == null) return;

    // 如果是测试账号，则直接写入
    if (username == "3200000000") {
      await secureStorage.write(
          key: 'synjonesAuth',
          value: "3200000000",
          iOptions: secureStorageIOSOptions);
      await secureStorage.write(
          key: 'eCardAccount',
          value: "3200000000",
          iOptions: secureStorageIOSOptions);

      if (Platform.isIOS || Platform.isAndroid) {
        const platform = MethodChannel('top.celechron.celechron/ecardWidget');
        await platform.invokeMethod('update');
      }
    }

    // 杭师大版暂不对接浙大校园卡小组件，避免将杭师大统一认证凭据发送到 ZjuAm。
  }

  static Future<void> logout() async {
    var secureStorage = const FlutterSecureStorage();
    await secureStorage.delete(
        key: 'synjonesAuth', iOptions: secureStorageIOSOptions);

    if (PlatformFeatures.hasWidgetSupport) {
      const platform = MethodChannel('top.celechron.celechron/ecardWidget');
      await platform.invokeMethod('logout');
    }
  }
}
