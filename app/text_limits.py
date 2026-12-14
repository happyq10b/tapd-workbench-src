# -*- coding: utf-8 -*-
"""T-267i91：文本字段字数限制 —— 后端字段注册表 + 校验。

与前端 ops/text_fields.src.js（内联进 index.html）保持同一份 key 集合。
本模块只描述「哪些字段可配置、默认上下限、是否落库」，具体限制值存库
（text_field_limits 表），运行时由 GET /api/settings/text_limits 下发。
"""

# T-267i102：本模块校验函数要抛 400 —— 此前未导入 HTTPException，真被调用即 NameError→500
from fastapi import HTTPException

# 字段注册表：key -> (name, module, max_default, min_default, storage)
# storage=1 落库字段（超限由后端拒绝/截断）；0 查询类（仅前端提示）
TEXT_FIELD_DEFS = {
    # ── 事项编辑/新增 ──
        'card_name':        ('事项名称',        '事项编辑/新增', 0,    1, 1, '事项工作台', '编辑/新增事项弹窗 · 名称', '事项主标题'),
        'card_desc':        ('事项描述',        '事项编辑/新增', 8000, 0, 1, '事项工作台', '编辑/新增事项弹窗 · 描述', '多行文本；后端原不截断'),
        'card_board':       ('归属板块',        '事项编辑/新增', 0,    1, 1, '事项工作台', '新增事项弹窗 · 归属板块', '下拉/输入选择'),
        'card_week':        ('周数维度',        '事项编辑/新增', 0,    0, 1, '事项工作台', '编辑/新增事项弹窗 · 周数', '自然周，可多选'),
        'subtask_title':    ('待办任务标题',    '事项编辑/新增', 0,    0, 1, '事项工作台', '编辑事项弹窗 · 子任务行内', '回车确认添加'),
        'card_comment':     ('事项评论',        '评论',          200,  0, 1, '事项工作台', '事项详情 · 评论框', '后端原限 200'),
    # ── 板块编辑/新增 ──
        'column_name':      ('板块名称',        '板块编辑/新增', 0,    1, 1, '事项工作台', '编辑/新增板块弹窗 · 名称', '板块主标题'),
        'column_desc':      ('板块说明',        '板块编辑/新增', 4000, 0, 1, '事项工作台', '编辑/新增板块弹窗 · 说明', '多行文本；后端原不截断'),
        'column_copy_name': ('复制板块名称',    '板块编辑/新增', 0,    1, 1, '事项工作台', '复制板块弹窗 · 名称', ''),
        'column_year':      ('归属年份',        '板块编辑/新增', 4,    4, 1, '事项工作台', '编辑板块弹窗 · 归属年份', '固定 4 位年份'),
    # ── 看板管理 ──
        'board_name':       ('看板名称',        '看板管理',      100,    1, 1, '事项工作台', '新建/编辑看板弹窗 · 名称', ''),
        'board_remark':     ('看板备注',        '看板管理',      0,    0, 1, '事项工作台', '新建看板弹窗 · 备注', '多行文本'),
        'board_col_name':   ('看板名称（表内）','看板管理',      100,  0, 1, '事项工作台', '看板表格 · 行内编辑', ''),
    # ── 周报撰写 ──
        'wk_board':         ('主要事项（板块）','周报撰写',      500,  1, 1, '周报工作台', '周报编辑表格 · 主要事项列', '周报表格行字段'),
        'wk_done':          ('完成情况',        '周报撰写',      9000, 1, 1, '周报工作台', '周报编辑表格 · 完成情况列', '事项+句号+进展 拼接后的正文'),
        'wk_extras':        ('周报备注',        '周报撰写',      2000, 0, 1, '周报工作台', '周报编辑区 · 备注', '选填；默认上限 2000（超管可在本页调整）'),
        'wk_progress_desc': ('每周进展',        '事项编辑/新增', 2000, 0, 1, '事项工作台', '事项详情 · 每周进展输入框', '逐周填写；后端原限 2000'),
        'wk_reject':        ('驳回意见',        '周报撰写',      0,    0, 1, '周报工作台', '下级状态卡 · 驳回意见框', '驳回时必填'),
    # ── 周报历史 ──
        'hk_reject':        ('打回意见',        '周报历史',      0,    0, 1, '周报工作台', '周报历史 · 审核行打回意见框', '打回时必填'),
    # ── 部门管理 ──
        'dept_slogan':      ('部门口号',        '部门管理',      200,  0, 1, '人员管理', '部门编辑弹窗 · 口号', ''),
        'dept_intro':       ('部门介绍',        '部门管理',      4000, 0, 1, '人员管理', '部门编辑弹窗 · 介绍', '多行文本'),
        'dept_honor_name':  ('荣誉名称',        '部门管理',      60,    0, 1, '人员管理', '部门荣誉列表 · 名称', ''),
    'dept_honor_remark':('荣誉备注',        '部门管理',      200,    0, 1),
    # ── 人员管理 ──
        'staff_empno':      ('工号',            '人员管理',      0,    0, 1, '人员管理', '人员信息表 · 行内编辑', ''),
        'staff_name':       ('姓名',            '人员管理',      0,    1, 1, '人员管理', '人员信息表 · 行内编辑', ''),
        'staff_account':    ('登录账号',        '人员管理',      0,    1, 1, '人员管理', '人员信息表 · 行内编辑', ''),
    'pf_native_province':('籍贯省',         '人员管理',      20,   0, 1),
        'pf_native_city':   ('籍贯市',          '人员管理',      20,   0, 1, '人员管理', '人员档案 · 籍贯市', ''),
        'pf_political':     ('政治面貌',        '人员管理',      20,   0, 1, '人员管理', '人员档案 · 政治面貌', ''),
        'pf_status':        ('个人状态',        '人员管理',      120,  0, 1, '人员管理', '人员档案 · 个人状态', ''),
        'pf_version':       ('版本号',          '人员管理',      20,   0, 1, '人员管理', '人员档案 · 版本号', ''),
    # ── 架构管理 ──
        'org_group_name':   ('架构组名称',      '架构管理',      0,    1, 1, '架构管理', '新增架构组弹窗 · 名称', ''),
        'arch_acc_name':    ('登录账号',        '架构管理',      0,    1, 1, '架构管理', '新增架构账号弹窗 · 账号', ''),
        'arch_acc_pwd':     ('初始密码',        '架构管理',      0,    1, 1, '架构管理', '新增架构账号弹窗 · 密码', '安全项，建议设置上限'),
        'arch_acc_boards':  ('可访问看板',      '架构管理',      0,    0, 1, '架构管理', '新增架构账号弹窗 · 可访问看板', '逗号分隔 ID'),
    # ── 账号管理 ──
        'team_name':        ('成员姓名',        '账号管理',      0,    1, 1, '账号管理', '新增账号弹窗 · 姓名', ''),
        'team_account':     ('登录账号',        '账号管理',      0,    1, 1, '账号管理', '新增账号弹窗 · 账号', ''),
    # ── 文章/公告 ──
        'notice_title':     ('文章标题',        '文章/公告',     100,  1, 1, '文章公告', '文章编辑弹窗 · 标题', ''),
        'notice_content':   ('文章正文',        '文章/公告',     4000, 1, 1, '文章公告', '文章编辑弹窗 · 正文', '多行文本'),
        'post_title':       ('公告标题',        '文章/公告',     0,    1, 1, '文章公告', '公告编辑弹窗 · 标题', ''),
        'post_content':     ('公告正文',        '文章/公告',     0,    0, 1, '文章公告', '公告编辑弹窗 · 正文', '多行文本'),
    # ── 评论 ──
        'column_comment':   ('板块评论',        '评论',          2000, 1, 1, '事项工作台', '板块详情 · 评论框', '后端原限 2000'),
    # ── 导入导出模板 ──
        'export_tpl_name':  ('导入模板名',      '导入导出模板',  50,    1, 1, '导入导出', '导出模板弹窗 · 名称', ''),
    # ── 查询/筛选类（storage=0，仅前端提示） ──
        'q_search':         ('全局搜索',        '查询筛选',      0, 0, 0, '事项工作台', '顶部工具栏 · 搜索框', '查询用，不落库'),
        'q_col_status':     ('状态筛选',        '查询筛选',      0, 0, 0, '事项工作台', '顶部筛选栏 · 状态', '查询用，不落库'),
        'q_attr':           ('属性筛选',        '查询筛选',      0, 0, 0, '事项工作台', '顶部筛选栏 · 属性', '查询用，不落库'),
        'q_cat':            ('类别筛选',        '查询筛选',      0, 0, 0, '事项工作台', '顶部筛选栏 · 类别', '查询用，不落库'),
        'q_person':         ('人员筛选',        '查询筛选',      0, 0, 0, '事项工作台', '顶部筛选栏 · 人员', '查询用，不落库'),
        'q_cc':             ('参与人筛选',      '查询筛选',      0, 0, 0, '事项工作台', '顶部筛选栏 · 参与人', '查询用，不落库'),
        'q_year':           ('年份筛选',        '查询筛选',      0, 0, 0, '事项工作台', '顶部筛选栏 · 年份', '查询用，不落库'),
        'q_week':           ('周数筛选',        '查询筛选',      0, 0, 0, '事项工作台', '顶部筛选栏 · 周数', '查询用，不落库'),
        'q_staff':          ('姓名搜索',        '查询筛选',      0, 0, 0, '人员管理', '人员信息 · 搜索框', '查询用，不落库'),
        'q_staff_media':    ('媒体库搜索',      '查询筛选',      0, 0, 0, '人员管理', '媒体库 · 搜索框', '查询用，不落库'),
        'q_staff_dept':     ('部门筛选',        '查询筛选',      0, 0, 0, '人员管理', '人员信息 · 部门筛选', '查询用，不落库'),
        'q_sync_board':     ('看板搜索',        '查询筛选',      0, 0, 0, '同步导入', '同步弹窗 · 搜索框', '查询用，不落库'),
        'q_sync_member':    ('成员搜索',        '查询筛选',      0, 0, 0, '同步导入', '同步弹窗 · 成员搜索', '查询用，不落库'),
        'q_col_seal':       ('板块封存搜索',    '查询筛选',      0, 0, 0, '同步导入', '同步弹窗 · 板块搜索', '查询用，不落库'),
        'q_audit_user':     ('日志操作人',      '查询筛选',      0, 0, 0, '操作日志', '日志筛选 · 操作人', '查询用，不落库'),
        'q_audit_ip':       ('日志 IP',         '查询筛选',      0, 0, 0, '操作日志', '日志筛选 · IP', '查询用，不落库'),
        'q_tpl':            ('模板搜索',        '查询筛选',      0, 0, 0, '排序设定', '模板筛选 · 搜索框', '查询用，不落库'),
        'q_org_boards':     ('架构看板搜索',    '查询筛选',      0, 0, 0, '架构管理', '架构管理 · 搜索框', '查询用，不落库'),
        'q_org_member':     ('任命成员姓名',    '查询筛选',      0, 0, 1, '架构管理', '架构节点 · 任命输入框', '联想搜索后写入任命'),
}

# 单字段上限的绝对天花板（防止误配把库写爆 / 性能塌陷）
TEXT_LIMIT_CEILING = 200000
TEXT_LIMIT_FLOOR_MIN = 0


def text_limit_defaults():
    """默认限制表：{key: {'max': int, 'min': int}}（0 = 无限制/无下限）"""
    return {k: {'max': v[2], 'min': v[3]} for k, v in TEXT_FIELD_DEFS.items()}


def text_field_meta():
    """字段元信息：{key: {'name','module','page','loc','hint','storage'}}（供配置页渲染）"""
    out = {}
    for k, v in TEXT_FIELD_DEFS.items():
        # v = (name, module, max, min, storage, page, loc, hint)
        out[k] = {'name': v[0], 'module': v[1], 'storage': v[4],
                  'page': v[5] if len(v) > 5 else '', 'loc': v[6] if len(v) > 6 else '',
                  'hint': v[7] if len(v) > 7 else ''}
    return out


# dbq 由 app.py 在导入本模块后注入（避免 app.py ↔ text_limits 循环导入）。
# ⚠️ 绝不能在此处写 try/except 兜底吞异常——那会让"读取配置失败"静默退化成
#    "永远返回默认值"，配置页存了值却读不回来（功能形同虚设）。
_dbq = None


def _set_dbq(fn):
    global _dbq
    _dbq = fn


def text_limit_stored_map():
    """从库里读已保存的限制；未配置的字段回落到默认值。
    返回 {key: {'max': int, 'min': int}}"""
    out = text_limit_defaults()
    if _dbq is None:
        raise RuntimeError('text_limits: dbq 未注入（配置读取不可用）')
    rows = _dbq('SELECT field_key, max_len, min_len FROM text_field_limits')
    for r in rows:
        k = r['field_key']
        if k not in out:
            continue
        try:
            mx = int(r['max_len'] or 0)
            mn = int(r['min_len'] or 0)
        except Exception:
            continue
        out[k] = {'max': max(0, mx), 'min': max(0, mn)}
    return out


def text_limit_of(field_key):
    """取单字段限制 {max, min}；未注册字段返回 None（不限制）。"""
    m = text_limit_stored_map()
    return m.get(field_key)


def text_check_field(field_key, value, label=None):
    """T-267i102：按【字数限制】配置校验**用户写入的业务字段**（前后端同源）。

    与 text_check 的区别（专门为"保存接口"设计，避免破坏既有必填/部分更新语义）：
      · 只校验**上限**与**非空时的下限**；
      · 空值不判 min —— 由各接口既有的必填校验负责，避免"只改其他字段"被误拒；
      · value 为 None 表示本次不更新该字段 → 直接放过。
    """
    if value is None:
        return value
    lim = text_limit_of(field_key)
    if not lim:
        return value
    s = value if isinstance(value, str) else (value or '')
    mx, mn = lim.get('max', 0), lim.get('min', 0)
    name = label or TEXT_FIELD_DEFS.get(field_key, (field_key,))[0]
    if mx and len(s) > mx:
        raise HTTPException(400, '%s %d/%d 字，超出 %d 字——请精简后再保存'
                            % (name, len(s), mx, len(s) - mx))
    if mn and s.strip() and len(s.strip()) < mn:
        raise HTTPException(400, '%s 至少 %d 字（当前 %d 字）'
                            % (name, mn, len(s.strip())))
    return s


def text_check(field_key, value, label=None, required=False):
    """按配置校验一个值：超上限 → 抛 400；低于下限 → 抛 400。
    返回清洗后的值（去掉首尾空白）。未注册字段原样返回。"""
    lim = text_limit_of(field_key)
    if not lim:
        return value
    s = value if isinstance(value, str) else (value or '')
    mx, mn = lim.get('max', 0), lim.get('min', 0)
    name = label or TEXT_FIELD_DEFS.get(field_key, (field_key,))[0]
    if mx and len(s) > mx:
        raise HTTPException(400, '%s %d/%d 字，超出 %d 字——请精简后再保存'
                            % (name, len(s), mx, len(s) - mx))
    if mn and len(s.strip()) < mn:
        raise HTTPException(400, '%s 至少 %d 字' % (name, mn))
    if required and not s.strip():
        raise HTTPException(400, '%s 不能为空' % name)
    return s
