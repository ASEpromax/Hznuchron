import 'package:celechron/utils/json_utils.dart';

class Session {
  String? id;
  late String name;
  late String teacher;
  String? teacherId; // GRS teacher ID for detail API calls
  String? location;
  bool confirmed;
  int dayOfWeek;
  late List<int> time;

  // firstHalf : 秋/春 需要上课
  // secondHalf: 夏/冬 需要上课
  // 举例：秋冬学期的课程，firstHalf为true，secondHalf也为true
  bool firstHalf = false;
  bool secondHalf = false;

  // oddWeek:  单周 需要上课
  // evenWeek: 双周 需要上课
  // 举例：单双周的课程，oddWeek为true，evenWeek也为true
  bool oddWeek;
  bool evenWeek;

  // 自定义单双周。目前仅在研究生课程中出现。
  bool customRepeat = false;
  List<int> customRepeatWeeks = [];

  // GRS course metadata (used when creating Course)
  double? credit;
  bool? online;
  String? type;

  String get semesterId => id!.substring(1, 12);
  bool get showOnTimetable => !customRepeat || customRepeatWeeks.length >= 3;

  static const String dayMap = '零一二三四五六日';

  Session.empty()
      : confirmed = true,
        oddWeek = false,
        evenWeek = false,
        dayOfWeek = 1;

  /*Session.fromAppService(Map<String, dynamic> json)
      : id = RegExp(r'(.*?-){5}\d+(?=.*\d{10})')
            .firstMatch(json['kcid'] as String)!
            .group(0)!,
        name = json['mc'],
        teacher = json['jsxm'],
        confirmed = (json['sfqd'] as int) == 1,
        dayOfWeek = json['xqj'],
        oddWeek = !json['zcxx'].contains("双"),
        evenWeek = !json['zcxx'].contains("单"),
        time = (json['jc'] as List<dynamic>).map((e) => int.parse(e)).toList(),
        location = json['skdd'] {
    if (json.containsKey('xq')) {
      var semester = json['xq'] as String;
      firstHalf = semester.contains("秋") || semester.contains("春");
      secondHalf = semester.contains("冬") || semester.contains("夏");
    }
  }*/

  /// 从文本里读出「上/下半学期」。
  ///
  /// 教务返回的半学期字段（`xxq`）并不可靠：可能是「秋/冬/春/夏」，也可能缺失或
  /// 只给数字码。所以除了它，还接受本次请求用的学期参数（形如 `1|秋`）。
  static ({bool first, bool second}) _halfFlagsFrom(Object? text) {
    final value = text?.toString() ?? '';
    return (
      first: value.contains('秋') || value.contains('春'),
      second: value.contains('冬') || value.contains('夏'),
    );
  }

  /// 解析一条教务课表条目。
  ///
  /// [requestedSeason] 是本次查询用的学期参数（`1|秋` / `1|冬` / `2|春` / `2|夏`）。
  /// **行内 `xxq` 说不清半学期时必须回落到它** —— 否则 firstHalf / secondHalf 会一起
  /// 留在 false，这节课就被 `firstHalfTimetable` / `secondHalfTimetable` 整个滤掉：
  /// 课程列表里有课、课时却是 0.0、课表空白，就是这个症状。
  factory Session.fromZdbk(Map<String, dynamic> json, {String? requestedSeason}) {
    // kcb 将课程名、教学班、教师和地点编码在 HTML 换行块中；
    // xxq 表示半学期，djj/skcd 分别提供起始节次和连续节数。
    final session = Session.empty()
      ..confirmed = asString(json['sfqd']) == '1'
      ..dayOfWeek = asInt(json['xqj']) ?? 1
      ..oddWeek = asString(json['dsz']) != '1'
      ..evenWeek = asString(json['dsz']) != '0'
      ..name = '未知课程'
      ..teacher = '未知教师'
      ..time = <int>[];
    //名称、教师、地点
    final courseBlock = asString(json['kcb']);
    if (courseBlock != null) {
      var nameTeacherPosition = RegExp(r'(.*?)<br>(.*?)<br>(.*?)<br>(.*?)zwf')
          .firstMatch(courseBlock);
      if (nameTeacherPosition != null) {
        // ZDBK上，课程名称中的括号有时会变成英文括号，此处统一改成中文括号
        session.name = nameTeacherPosition
            .group(1)!
            .replaceAll('(', '（')
            .replaceAll(')', '）');
        session.teacher = nameTeacherPosition.group(3) ?? '未知教师';
        session.location = nameTeacherPosition.group(4) == ''
            ? null
            : nameTeacherPosition.group(4);
      }
    }
    // 短学期 or 长学期：行内字段优先，它说不清时用本次请求的学期兜底
    final fromRow = _halfFlagsFrom(json['xxq']);
    if (fromRow.first || fromRow.second) {
      session.firstHalf = fromRow.first;
      session.secondHalf = fromRow.second;
    } else {
      final fromRequest = _halfFlagsFrom(requestedSeason);
      session.firstHalf = fromRequest.first;
      session.secondHalf = fromRequest.second;
    }
    // 第几节
    final initial = asInt(json['djj']);
    final duration = asInt(json['skcd']);
    if (initial != null && duration != null && duration > 0) {
      session.time = List<int>.generate(duration, (index) => initial + index);
    }
    if (session.time.isEmpty) {
      throw const FormatException('课表条目缺少有效节次');
    }
    return session;
  }

  /// 解析新版正方教务（jwglxt `xskbcx_cxXsKb.html` `kbList`）课表条目，
  /// 若检测到 ZDBK 风格的 `kcb` HTML 块则自动回退到 [Session.fromZdbk]。
  factory Session.fromZhengfang(
    Map<String, dynamic> json, {
    String? requestedSeason,
  }) {
    final kcb = asString(json['kcb']);
    if (kcb != null && kcb.contains('<br>')) {
      return Session.fromZdbk(json, requestedSeason: requestedSeason);
    }

    final session = Session.empty()
      ..id = asString(json['jxb_id']) ??
          asString(json['kch_id']) ??
          asString(json['kch'])
      ..confirmed = true
      ..dayOfWeek = asInt(json['xqj']) ?? 1
      ..name = (asString(json['kcmc']) ?? '未知课程')
          .replaceAll('(', '（')
          .replaceAll(')', '）')
      ..teacher = asString(json['xm']) ?? asString(json['jsxx']) ?? '未知教师'
      ..credit = asDouble(json['xf'])
      ..time = <int>[];

    final loc = asString(json['cdmc'])?.trim();
    session.location = (loc == null || loc.isEmpty) ? null : loc;

    // 解析节次：支持 "1-2"、"3-5"、"1,2"、"6" 等正方 jcs/jcor 格式，兜底 djj/skcd
    final jcsRaw =
        asString(json['jcs']) ?? asString(json['jcor']) ?? asString(json['jc']);
    if (jcsRaw != null && jcsRaw.trim().isNotEmpty) {
      final rangeMatch = RegExp(r'(\d+)\s*[-–—~～]\s*(\d+)').firstMatch(jcsRaw);
      if (rangeMatch != null) {
        final start = int.parse(rangeMatch.group(1)!);
        final end = int.parse(rangeMatch.group(2)!);
        if (start > 0 && end >= start) {
          session.time =
              List<int>.generate(end - start + 1, (index) => start + index);
        }
      } else {
        session.time = RegExp(r'\d+')
            .allMatches(jcsRaw)
            .map((m) => int.parse(m.group(0)!))
            .where((n) => n > 0)
            .toList();
      }
    }
    if (session.time.isEmpty) {
      final initial = asInt(json['djj']);
      final duration = asInt(json['skcd']);
      if (initial != null && duration != null && duration > 0) {
        session.time =
            List<int>.generate(duration, (index) => initial + index);
      }
    }
    if (session.time.isEmpty) {
      throw const FormatException('正方课表条目缺少有效节次');
    }

    // 解析周次 zcd（如 "1-16周"、"1-15周(单)"、"2-16周(双)"、"1-8周,10-16周"）
    final zcd = asString(json['zcd'])?.trim() ?? '';
    if (zcd.contains('单') && !zcd.contains('双')) {
      session.oddWeek = true;
      session.evenWeek = false;
    } else if (zcd.contains('双') && !zcd.contains('单')) {
      session.oddWeek = false;
      session.evenWeek = true;
    } else {
      session.oddWeek = true;
      session.evenWeek = true;
    }

    final weeks = <int>{};
    for (final part in zcd.split(RegExp(r'[,，、]'))) {
      final rangeMatch = RegExp(r'(\d+)\s*[-–—~～]\s*(\d+)').firstMatch(part);
      if (rangeMatch != null) {
        final start = int.parse(rangeMatch.group(1)!);
        final end = int.parse(rangeMatch.group(2)!);
        final onlyOdd = part.contains('单') && !part.contains('双');
        final onlyEven = part.contains('双') && !part.contains('单');
        for (var w = start; w <= end; w++) {
          if (onlyOdd && w.isEven) continue;
          if (onlyEven && w.isOdd) continue;
          weeks.add(w);
        }
      } else {
        final single = RegExp(r'(\d+)').firstMatch(part);
        if (single != null) {
          weeks.add(int.parse(single.group(1)!));
        }
      }
    }

    if (weeks.isNotEmpty) {
      session.firstHalf = weeks.any((w) => w <= 8);
      session.secondHalf = weeks.any((w) => w >= 9);
      if (!session.firstHalf && !session.secondHalf) {
        session.firstHalf = true;
        session.secondHalf = true;
      }
    } else {
      final fromRequest = _halfFlagsFrom(requestedSeason);
      if (fromRequest.first || fromRequest.second) {
        session.firstHalf = fromRequest.first;
        session.secondHalf = fromRequest.second;
      } else {
        session.firstHalf = true;
        session.secondHalf = true;
      }
    }

    return session;
  }

  Map<String, dynamic> toJson() => {
        'id': id,
        'name': name,
        'teacher': teacher,
        'teacherId': teacherId,
        'confirmed': confirmed,
        'firstHalf': firstHalf,
        'secondHalf': secondHalf,
        'oddWeek': oddWeek,
        'evenWeek': evenWeek,
        'day': dayOfWeek,
        'time': time,
        'location': location,
        'customRepeat': customRepeat,
        'customRepeatWeeks': customRepeatWeeks,
        'credit': credit,
        'online': online,
        'type': type,
      };

  Session.fromJson(Map<String, dynamic> json)
      : id = asString(json['id']),
        name = asString(json['name']) ?? '未知课程',
        teacher = asString(json['teacher']) ?? '未知教师',
        teacherId = asString(json['teacherId']),
        confirmed = asBool(json['confirmed']) ?? true,
        firstHalf = asBool(json['firstHalf']) ?? false,
        secondHalf = asBool(json['secondHalf']) ?? false,
        oddWeek = asBool(json['oddWeek']) ?? true,
        evenWeek = asBool(json['evenWeek']) ?? true,
        dayOfWeek = asInt(json['day']) ?? 1,
        time = (asDynamicList(json['time']) ?? const [])
            .map(asInt)
            .whereType<int>()
            .toList(),
        location = asString(json['location']),
        customRepeat = asBool(json['customRepeat']) ?? false,
        customRepeatWeeks =
            (asDynamicList(json['customRepeatWeeks']) ?? const [])
                .map(asInt)
                .whereType<int>()
                .toList(),
        credit = asDouble(json['credit']),
        online = asBool(json['online']),
        type = asString(json['type']);

  String get chineseTime {
    var timeString =
        '${(oddWeek & evenWeek) ? '' : oddWeek ? '单 - ' : '双 - '}周${dayMap[dayOfWeek]}第';
    for (var i = 0; i < time.length; i++) {
      timeString += time[i].toString();
      if (i != time.length - 1) {
        timeString += ', ';
      }
    }
    timeString.trimRight();
    timeString += '节';
    return timeString;
  }
}
