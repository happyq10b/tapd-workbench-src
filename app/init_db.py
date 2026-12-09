# -*- coding: utf-8 -*-
"""数据库初始化：建表 + 首次导入宽表 CSV"""
import sqlite3, csv, os, json, re

DB_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'app.db')
CSV_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'data', '全部看板_2026年度_总宽表.csv')

SCHEMA = """
PRAGMA journal_mode=WAL;

CREATE TABLE IF NOT EXISTS cards (
    card_id        TEXT PRIMARY KEY,
    board_id       TEXT NOT NULL,
    board_name     TEXT NOT NULL DEFAULT '',
    column_id      TEXT NOT NULL DEFAULT '',
    column_name    TEXT NOT NULL DEFAULT '',
    workspace_id   TEXT NOT NULL DEFAULT '',
    card_name      TEXT NOT NULL DEFAULT '',
    status         TEXT NOT NULL DEFAULT '',
    status_name    TEXT NOT NULL DEFAULT '',
    priority       TEXT NOT NULL DEFAULT '',
    creator        TEXT NOT NULL DEFAULT '',
    owner          TEXT NOT NULL DEFAULT '',
    cc             TEXT NOT NULL DEFAULT '',
    follower       TEXT NOT NULL DEFAULT '',
    begin          TEXT NOT NULL DEFAULT '',
    due            TEXT NOT NULL DEFAULT '',
    completed      TEXT NOT NULL DEFAULT '',
    created        TEXT NOT NULL DEFAULT '',
    modified       TEXT NOT NULL DEFAULT '',
    description    TEXT NOT NULL DEFAULT '',
    attachment_count TEXT NOT NULL DEFAULT '',
    label          TEXT NOT NULL DEFAULT '',
    b_sort         TEXT NOT NULL DEFAULT '',
    entity_type    TEXT NOT NULL DEFAULT '',
    cover_setted   TEXT NOT NULL DEFAULT '',
    cover_info     TEXT NOT NULL DEFAULT '',
    is_filed       TEXT NOT NULL DEFAULT '',
    created_from   TEXT NOT NULL DEFAULT '',
    date_status    TEXT NOT NULL DEFAULT '',
    due_time_ux    TEXT NOT NULL DEFAULT '',
    begin_date_status TEXT NOT NULL DEFAULT '',
    begin_time_ux  TEXT NOT NULL DEFAULT '',
    comments       TEXT NOT NULL DEFAULT '',
    column_sort    TEXT NOT NULL DEFAULT '',
    board_status   TEXT NOT NULL DEFAULT '',
    board_creator  TEXT NOT NULL DEFAULT '',
    parent_id      TEXT NOT NULL DEFAULT '',
    version        INTEGER NOT NULL DEFAULT 1,
    deleted        INTEGER NOT NULL DEFAULT 0,
    -- 逾期天数（T-191j 结算）：状态变为「已完成」时结算一次 ——
    --   完成日 - 截止日：逾期完成=正数 / 提前完成=负数 / 当天完成=0；无截止日期=NULL。
    --   只在转入 done 时写（含 done 状态下修改截止日期时重算），离开 done 不清空（留档）。
    overdue_days   INTEGER,
    week_no        TEXT NOT NULL DEFAULT '',   -- 周数维度，如「2026年第41周」（自然周：周一~周日）
    copy_from      TEXT NOT NULL DEFAULT ''    -- 复制来源 card_id（空 = 非副本）
);
CREATE INDEX IF NOT EXISTS idx_cards_board ON cards(board_id);
CREATE INDEX IF NOT EXISTS idx_cards_status ON cards(status);
CREATE INDEX IF NOT EXISTS idx_cards_deleted ON cards(deleted);
CREATE INDEX IF NOT EXISTS idx_cards_parent ON cards(parent_id);

CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL DEFAULT 'viewer',   -- viewer/editor/admin
    allowed_boards TEXT NOT NULL DEFAULT '*',        -- '*' 或逗号分隔 board_id
    allowed_columns TEXT NOT NULL DEFAULT '*',       -- '*' 或 JSON {board_id:[column_id,...]} 板块级细分
    avatar        TEXT NOT NULL DEFAULT '',          -- 头像（data URL）
    photo         TEXT NOT NULL DEFAULT '',          -- 个人照片（data URL，形象照）
    status_text   TEXT NOT NULL DEFAULT '',          -- 个人状态（顶部状态栏展示）
    active_seq    INTEGER NOT NULL DEFAULT 0,        -- 会话代数（#110 单点登录）：每次登录+1，旧 token 立即失效
    last_login_at TEXT NOT NULL DEFAULT '',           -- 本次会话登录时间（#111 在线用户管理）
    last_login_ip TEXT NOT NULL DEFAULT '',           -- 本次会话登录 IP（#111）
    created_at    TEXT NOT NULL DEFAULT (datetime('now','localtime'))
);

CREATE TABLE IF NOT EXISTS team_members (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    name       TEXT NOT NULL UNIQUE,
    workgroups TEXT NOT NULL DEFAULT '',        -- 所属工作组（原 groups），分号分隔工作组名
    account    TEXT NOT NULL DEFAULT '',        -- 关联登录账号 users.username，可空
    created_at TEXT NOT NULL DEFAULT (datetime('now','localtime'))
);

CREATE TABLE IF NOT EXISTS workgroups (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL,
    parent_id   INTEGER NOT NULL DEFAULT 0,    -- 上级工作组 id，0=顶层部门
    leader      TEXT NOT NULL DEFAULT '',      -- 组长，必须存在于 team_members.name
    function    TEXT NOT NULL DEFAULT '',      -- 职能（非必填）
    boards      TEXT NOT NULL DEFAULT '',      -- 板块绑定：'*'=全部，逗号分隔 board_id，空=未绑定（跟随账号权限）
    created_at  TEXT NOT NULL DEFAULT (datetime('now','localtime')),
    UNIQUE(parent_id, name)
);

CREATE TABLE IF NOT EXISTS boards (
    board_id      TEXT PRIMARY KEY,
    board_name    TEXT NOT NULL DEFAULT '',
    workspace_id  TEXT NOT NULL DEFAULT '',   -- ⚠️ 已废弃（#207-bis 2026-11-20）：boards 级 TAPD 工作空间 ID 无业务依赖，应用层停读写；列保留 = 20+ 夹具测试显式列名 INSERT 兼容 + /api/import 备份恢复兼容
    owner         TEXT NOT NULL DEFAULT '',    -- 看板负责人（ACL：owner + participants 命中才可见）
    creator       TEXT NOT NULL DEFAULT '',    -- #206 看板创建人（账号；新建/复制时写入，历史由迁移回填）
    participants  TEXT NOT NULL DEFAULT '',    -- 看板参与人（ACL，逗号分隔的账号）
    sort          INTEGER NOT NULL DEFAULT 0,  -- 排序权重（小在前）
    created_at    TEXT NOT NULL DEFAULT (datetime('now','localtime')),
    copy_from     TEXT NOT NULL DEFAULT '',    -- 复制来源 board_id（空 = 非副本）
    archived      INTEGER NOT NULL DEFAULT 0,  -- #205ad 封存标记（1=已封存：不对外展示，仅看板管理可见）
    archived_at   TEXT,                        -- #205ad-bis-3 最近一次封存时间（启用后清空，历史查审计日志）
    archived_by   TEXT                         -- #205ad-bis-3 最近一次封存操作人（启用后清空）
);
CREATE INDEX IF NOT EXISTS idx_boards_sort ON boards(sort, board_id);

-- 用户个人看板排序（2026-11-09 #101）：
--   默认布局 = boards.sort（超级管理员定义的全局默认）；
--   用户在【看板管理】拖拽后，把**该用户自己的**完整顺序固化在这里，
--   后续该用户的一切看板列表（看板管理 / 顶部目录带 / 外部目录）以个人布局为准。
--   未出现在个人布局里的看板（新建等）按默认布局顺序追加在尾部。
CREATE TABLE IF NOT EXISTS user_board_sorts (
    username   TEXT NOT NULL,
    board_id   TEXT NOT NULL,
    pos        INTEGER NOT NULL DEFAULT 0,   -- 顺序权重（小在前）
    updated_at TEXT NOT NULL DEFAULT (datetime('now','localtime')),
    PRIMARY KEY (username, board_id)
);

-- 看板管理（配置板块）：年份 / 归属部门 / 属性 / 状态 四维配置
-- 归属部门不再用固定枚举，改由【架构管理】的部门层级决定：
--   dept         归属部门名称（冗余存储，便于按名称分组展示）
--   dept_node_id 归属部门对应的 org_nodes.id（权威关联；0=未配置）
-- 年份/状态的枚举仍由 CHECK 约束限定。
-- 看板配置：只管归属部门 / 状态 / 备注。
-- ⚠️ **归属年份不在这里** —— 年份已下沉到【板块】层（board_columns.year）。
-- ⚠️ **属性（日常/专项）也不在这里**（T-267i217 用户 2026-12-08）：该属性只存在于
--    【板块】层（board_columns.nature）。attr 列保留为空兼容列（旧快照/旧客户端可能
--    仍带该字段，保留可避免回放失败），应用层不再读写。
CREATE TABLE IF NOT EXISTS board_config (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    board_id    TEXT NOT NULL DEFAULT '',
    dept        TEXT NOT NULL DEFAULT '',
    dept_node_id INTEGER NOT NULL DEFAULT 0,
    attr        TEXT NOT NULL DEFAULT '',
    status      TEXT NOT NULL DEFAULT '启用' CHECK (status IN ('启用','封存')),
    remark      TEXT NOT NULL DEFAULT '',
    created_at  TEXT NOT NULL DEFAULT (datetime('now','localtime')),
    collab_depts TEXT NOT NULL DEFAULT '',
    UNIQUE(board_id)
);
CREATE INDEX IF NOT EXISTS idx_board_config ON board_config(dept);
-- 注：idx_board_config_dept 依赖 dept_node_id，老库需先补列才能建索引，
--     统一放在 _migrate_schema() 的 ALTER/重建之后创建。

-- ============================================================
-- 组织架构（新模型）
--
-- 与旧表 workgroups 的关系：
--   workgroups 保留为「架构节点」的兼容视图（id/name/parent_id/boards 等），
--   旧权限逻辑（_leader_boards / _group_boards）继续读它，零改动。
--   本组三张表承载新需求：节点类型、岗位角色、多重归属（一人多岗）。
--
-- org_nodes —— 架构节点（一棵树）
--   node_type 决定它能有哪些岗位、能挂在什么下面：
--     center  中心（顶级，唯一，parent_id=0）
--     dept    部门（挂在中心下）
--     group   常规小组（挂在部门下）
--     special 专项小组（可挂在中心或部门下 —— 跨部门临时协作）
--   is_anchor=1 表示该节点同时是 workgroups 中的可见节点（数据同源）。
--
-- org_roles —— 岗位定义（节点类型 → 可设岗位）
--   unique_slot=1 表示该岗位在一个节点内**至多一人**（组长/部门长/中心负责人…），
--   unique_slot=0 表示**可多人**（组员/骨干…）。
--
-- org_appointments —— 任职关系（人与节点的多对多 + 岗位）
--   同一节点同一人同一岗位唯一（UNIQUE(node_id,member_id,role)）；
--   同一节点同一人可担任多个岗位（一人多岗）；
--   同一人可在多个节点任职（一人多组织）。
--   唯一性由「节点内岗位唯一槽位」在应用层保证（DB 层用 partial unique index）。
-- ============================================================
CREATE TABLE IF NOT EXISTS org_nodes (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL,
    node_type   TEXT NOT NULL DEFAULT 'group'
                CHECK (node_type IN ('center','dept','group','special')),
    parent_id   INTEGER NOT NULL DEFAULT 0,   -- 上级节点 id；0=顶级（中心）
    wg_id       INTEGER NOT NULL DEFAULT 0,   -- 关联 workgroups.id（兼容视图），0=未关联
    is_anchor   INTEGER NOT NULL DEFAULT 0,   -- 1=主架构锚点节点（与 workgroups 一一对应）
    function    TEXT NOT NULL DEFAULT '',
    sort        INTEGER NOT NULL DEFAULT 0,
    created_at  TEXT NOT NULL DEFAULT (datetime('now','localtime')),
    -- 分级权限模型（2026-11-02）：架构层的负责人与参与人
    owner         TEXT NOT NULL DEFAULT '',   -- 架构负责人（账号）
    participants  TEXT NOT NULL DEFAULT '',   -- 架构参与人（逗号分隔的账号）
    UNIQUE(parent_id, name)
);
CREATE INDEX IF NOT EXISTS idx_org_nodes_parent ON org_nodes(parent_id);
CREATE INDEX IF NOT EXISTS idx_org_nodes_wg ON org_nodes(wg_id);

-- 岗位定义：每个节点类型可配置的岗位清单
CREATE TABLE IF NOT EXISTS org_roles (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    node_type   TEXT NOT NULL CHECK (node_type IN ('center','dept','group','special')),
    role_key    TEXT NOT NULL,                -- 岗位标识，如 group_leader
    role_name   TEXT NOT NULL,                -- 岗位显示名，如 组长
    unique_slot INTEGER NOT NULL DEFAULT 0,   -- 1=该节点内至多一人；0=可多人
    sort        INTEGER NOT NULL DEFAULT 0,
    UNIQUE(node_type, role_key)
);
CREATE INDEX IF NOT EXISTS idx_org_roles_type ON org_roles(node_type, sort);

-- 任职关系：人 × 节点 × 岗位
CREATE TABLE IF NOT EXISTS org_appointments (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    node_id     INTEGER NOT NULL,
    member_id   INTEGER NOT NULL,
    role_key    TEXT NOT NULL,
    is_primary  INTEGER NOT NULL DEFAULT 0,   -- 1=主岗（该人以此节点为第一归属）
    created_at  TEXT NOT NULL DEFAULT (datetime('now','localtime')),
    UNIQUE(node_id, member_id, role_key),
    FOREIGN KEY (node_id) REFERENCES org_nodes(id) ON DELETE CASCADE,
    FOREIGN KEY (member_id) REFERENCES team_members(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_org_appt_node ON org_appointments(node_id);
CREATE INDEX IF NOT EXISTS idx_org_appt_member ON org_appointments(member_id);
-- 「节点内唯一槽位」岗位的强约束：同一节点同一 unique_slot 岗位只能有一个人。
-- ⚠️ SQLite 的 partial index 的 WHERE 子句**不允许子查询**（不能引用 org_roles），
--    因此这里把唯一槽位岗位键写死。与 org_roles 中的 unique_slot=1 集合保持一致
--    （中心负责人 / 总经理 / 中心文书 / 部门长 / 部门文书 / 组长），改岗位表时必须同步改这里。
CREATE UNIQUE INDEX IF NOT EXISTS ux_org_unique_slot
    ON org_appointments(node_id, role_key)
    WHERE role_key IN ('center_head','gm','center_clerk','dept_head','dept_clerk','group_leader');


-- 部门主页：文化展示区（标语 / 职能介绍 / 团队合照）
-- dept 与 DEPT_ORDER 的部门名一一对应；一个部门一条记录
CREATE TABLE IF NOT EXISTS dept_profile (
    dept        TEXT PRIMARY KEY,              -- 部门名（财务中心 / 核算部 / 总账部 / 管理部 / 资金部 / 商务部）
    slogan      TEXT NOT NULL DEFAULT '',      -- 文化标语
    intro       TEXT NOT NULL DEFAULT '',      -- 部门职能介绍
    photo       TEXT NOT NULL DEFAULT '',      -- 团队合照（data URL）
    updated_at  TEXT NOT NULL DEFAULT (datetime('now','localtime'))
);

-- 部门主页：标杆部门 / 模范个人
-- kind: 'dept' 标杆部门 / 'person' 模范个人
-- target_name: 标杆部门名或模范个人姓名
CREATE TABLE IF NOT EXISTS dept_honors (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    dept         TEXT NOT NULL,                 -- 归属部门（挂在哪个部门的页面上）
    kind         TEXT NOT NULL DEFAULT 'dept',  -- 'dept'=标杆部门 / 'person'=模范个人
    target_name  TEXT NOT NULL DEFAULT '',      -- 标杆部门名 / 模范个人姓名
    photo        TEXT NOT NULL DEFAULT '',      -- 照片（data URL）
    remark       TEXT NOT NULL DEFAULT '',      -- 备注说明
    sort         INTEGER NOT NULL DEFAULT 0,   -- 排序权重（小在前）
    created_at   TEXT NOT NULL DEFAULT (datetime('now','localtime'))
);
CREATE INDEX IF NOT EXISTS idx_dept_honors ON dept_honors(dept, kind, sort);

-- 部门介绍页：发文（支持发图）
-- images 是图片 data URL 的分号分隔串（与 mentions 同口径）
CREATE TABLE IF NOT EXISTS dept_posts (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    dept        TEXT NOT NULL,
    title       TEXT NOT NULL DEFAULT '',
    content     TEXT NOT NULL DEFAULT '',
    images      TEXT NOT NULL DEFAULT '',
    author      TEXT NOT NULL DEFAULT '',
    created_at  TEXT NOT NULL DEFAULT (datetime('now','localtime'))
);
CREATE INDEX IF NOT EXISTS idx_dept_posts ON dept_posts(dept, id);

-- 公告栏：工作台顶部横幅位置展示的平台公告
-- scope: 'all' 全局公告 | 部门名（按部门显示各自的公告）
-- enabled: 0 = 暂停展示（保留内容，便于下次启用）
CREATE TABLE IF NOT EXISTS notices (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    scope       TEXT NOT NULL DEFAULT 'all',   -- 'all' 或部门名
    title       TEXT NOT NULL DEFAULT '',
    content     TEXT NOT NULL DEFAULT '',
    author      TEXT NOT NULL DEFAULT '',
    enabled     INTEGER NOT NULL DEFAULT 1,    -- 0 暂停 / 1 展示
    sort        INTEGER NOT NULL DEFAULT 0,    -- 排序权重（小在前）
    created_at  TEXT NOT NULL DEFAULT (datetime('now','localtime'))
);
CREATE INDEX IF NOT EXISTS idx_notices ON notices(scope, enabled, sort);

-- 板块元信息（看板内的分组，如「成本组（第1周）」）
-- 板块本身此前只隐含在 cards.column_name 中，没有独立记录，
-- 导致「创建日期 / 性质 / 置顶」无处存放。这里补一张表：
--   col_key      = board_id + '::' + column_name，稳定业务主键
--   column_id    = TAPD 原始列 ID（板块级权限 perm_pass 依赖它）
--   nature       = 性质：日常 / 专项
--   pinned       = 置顶标记（作用域：所在看板内）
CREATE TABLE IF NOT EXISTS board_columns (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    col_key     TEXT NOT NULL UNIQUE,
    column_id   TEXT NOT NULL DEFAULT '',
    board_id    TEXT NOT NULL DEFAULT '',
    column_name TEXT NOT NULL DEFAULT '',
    created_at  TEXT NOT NULL DEFAULT (datetime('now','localtime')),
    creator     TEXT NOT NULL DEFAULT '',
    nature      TEXT NOT NULL DEFAULT '日常' CHECK (nature IN ('日常','专项')),
    -- 板块类别（T-209 2026-11-24）：五大类别，必选；应用层校验枚举（此处只锁默认值，
    --   CHECK 不加——历史遗留脏值不该让整表写入炸掉，与 nature 的差异见 T-209）
    category    TEXT NOT NULL DEFAULT '年度重点工作',
    -- 板块结存（T-213）：1=结存（不可见+不可编辑，徽标不计）；应用层校验
    sealed      INTEGER NOT NULL DEFAULT 0,
    year        TEXT NOT NULL DEFAULT '',
    pinned      INTEGER NOT NULL DEFAULT 0,
    copy_from   TEXT NOT NULL DEFAULT '',
    owner       TEXT NOT NULL DEFAULT '',   -- 板块负责人（ACL：owner + participants 命中才可见）
    participants TEXT NOT NULL DEFAULT '',  -- 板块参与人（ACL，逗号分隔的账号）
    -- 板块「完成情况」（2026-11-04 需求3）：由**板块负责人**手动标记的完成状态
    --   open=未完成 / progressing=进行中 / done=已完成
    -- ⚠️ 与进度条（done/total，自动统计）**互不冲突**：进度条是统计口径，
    --    completion 是负责人对整体完成度的**声明**，两者并存展示。
    completion  TEXT NOT NULL DEFAULT 'open',
    -- 板块描述（2026-11-09 #93）：编辑/新建板块弹窗的可选说明文字，板块标题 tooltip 展示
    description TEXT NOT NULL DEFAULT '',
    -- 板块截止日期（T-0188 倒计时）：YYYY-MM-DD，空 = 未设置
    due_date    TEXT NOT NULL DEFAULT '',
    -- 逾期天数（T-191j 结算）：completion 变为「已完成」时结算一次，口径与 cards 同
    overdue_days INTEGER
);
CREATE INDEX IF NOT EXISTS idx_board_columns_board ON board_columns(board_id);
CREATE INDEX IF NOT EXISTS idx_board_columns_name ON board_columns(column_name);

CREATE TABLE IF NOT EXISTS actions (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    card_id     TEXT NOT NULL,
    username    TEXT NOT NULL,
    action      TEXT NOT NULL,        -- create/update/delete/comment
    detail      TEXT NOT NULL DEFAULT '',
    created_at  TEXT NOT NULL DEFAULT (datetime('now','localtime'))
);
CREATE INDEX IF NOT EXISTS idx_actions_card ON actions(card_id);

CREATE TABLE IF NOT EXISTS comments (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    card_id     TEXT NOT NULL,
    username    TEXT NOT NULL,
    content     TEXT NOT NULL DEFAULT '',
    mentions    TEXT NOT NULL DEFAULT '',      -- 被 @ 的成员名，分号分隔（与 owner 字段同口径）
    created_at  TEXT NOT NULL DEFAULT (datetime('now','localtime'))
);
CREATE INDEX IF NOT EXISTS idx_comments_card ON comments(card_id);

-- 每周进展（T-215 2026-11-24）：父子事项预览界面按所选周数逐周登记进展内容。
-- PK(card_id, week) 幂等：同周重复保存=覆盖；事项周数变更后未勾选周的记录
-- 保留在表中（不随渲染丢弃），重新勾选该周即恢复显示。
CREATE TABLE IF NOT EXISTS card_week_progress (
    card_id     TEXT NOT NULL,
    week        TEXT NOT NULL,                 -- 周数原文，如「2026年第47周」（与 cards.week_no 同口径）
    content     TEXT NOT NULL DEFAULT '',
    updated_by  TEXT NOT NULL DEFAULT '',
    updated_at  TEXT NOT NULL DEFAULT (datetime('now','localtime')),
    PRIMARY KEY (card_id, week)
);

-- 周报集成（T-250）：按组织层级逐层上推的独立周报体系
-- 组员→组长→部门文书→部门长→中心文书→总经理→中心负责人，与事项工作台完全隔离（快照副本，零回写）
CREATE TABLE IF NOT EXISTS weekly_reports (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    week         TEXT NOT NULL,                -- 周数标签「2026年第48周」（ISO 自然周口径）
    username     TEXT NOT NULL,                -- 填报人（登录账号）
    name         TEXT NOT NULL DEFAULT '',     -- 填报人姓名
    level        INTEGER NOT NULL DEFAULT 1,   -- 链上层级：1组员 2组长 3部门文书 4部门长 5中心文书 6总经理 7中心负责人
    role_key     TEXT NOT NULL DEFAULT '',     -- 填报角色（org_appointments.role_key）
    node_id      INTEGER NOT NULL DEFAULT 0,   -- 填报锚点节点（组/部门/中心）
    status       TEXT NOT NULL DEFAULT 'draft',-- draft草稿/rejected打回/submitted已提交/reviewed已审核/archived归档
    content      TEXT NOT NULL DEFAULT '{}',   -- 模板数据 JSON（拉取快照副本，与 cards 零关联）
    extras       TEXT NOT NULL DEFAULT '',     -- 本级附加栏（重点工作/风险协调等，按层级模板）
    title        TEXT NOT NULL DEFAULT '',     -- T-263 显示名：2026年第48周 / 2026年第48周-草稿1（提交后转正为周名）
    submitted_at TEXT NOT NULL DEFAULT '',
    updated_at   TEXT NOT NULL DEFAULT (datetime('now','localtime'))
);
CREATE TABLE IF NOT EXISTS weekly_report_items (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    report_id INTEGER NOT NULL,
    seq       INTEGER NOT NULL DEFAULT 0,      -- 行序
    category  TEXT NOT NULL DEFAULT '',        -- 类别（五枚举）
    board     TEXT NOT NULL DEFAULT '',        -- 板块名（快照）
    item      TEXT NOT NULL DEFAULT '',        -- 事项名（快照）
    progress  TEXT NOT NULL DEFAULT '',        -- 每周进展（快照）
    src_card  TEXT NOT NULL DEFAULT ''         -- 来源事项 id（仅跳转导航用；快照仍零回写）
);
CREATE TABLE IF NOT EXISTS weekly_report_flows (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    report_id INTEGER NOT NULL,
    reviewer  TEXT NOT NULL DEFAULT '',        -- 审核人账号
    action    TEXT NOT NULL DEFAULT '',        -- approve/reject/edit
    comment   TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT (datetime('now','localtime'))
);
CREATE TABLE IF NOT EXISTS weekly_report_reminds (
    week     TEXT NOT NULL,
    target   TEXT NOT NULL,                    -- 被催促人账号
    count    INTEGER NOT NULL DEFAULT 0,
    last_at  TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (week, target)
);

-- T-267i189（用户 2026-12-07）：事项「每周进展」催更 —— 板块负责人/管理员可催事项负责人更新当周进展。
--   与周报催促分开记（互不占用半小时窗口）：键 = (card_id, week, target)。
CREATE TABLE IF NOT EXISTS card_week_reminds (
    card_id  TEXT NOT NULL,
    week     TEXT NOT NULL,
    target   TEXT NOT NULL,                    -- 被催促人账号（事项负责人）
    count    INTEGER NOT NULL DEFAULT 0,
    last_at  TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (card_id, week, target)
);

-- 消息中心：@ 提及与相关消息的收件箱
-- kind: 'mention'（被 @ 提及） / 'system'（系统消息）
-- 状态：unread 未读 / read 已读
CREATE TABLE IF NOT EXISTS messages (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    receiver    TEXT NOT NULL,                  -- 接收人（登录账号）
    sender      TEXT NOT NULL DEFAULT '',       -- 发送人
    card_id     TEXT NOT NULL DEFAULT '',       -- 关联事项（可空，如部门通知）
    kind        TEXT NOT NULL DEFAULT 'mention',
    content     TEXT NOT NULL DEFAULT '',
    read_at     TEXT NOT NULL DEFAULT '',       -- 空 = 未读
    created_at  TEXT NOT NULL DEFAULT (datetime('now','localtime'))
);
CREATE INDEX IF NOT EXISTS idx_messages_receiver ON messages(receiver, read_at, id);
CREATE INDEX IF NOT EXISTS idx_messages_card ON messages(card_id);

CREATE TABLE IF NOT EXISTS card_subtasks (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    card_id     TEXT NOT NULL,           -- 所属卡片
    title       TEXT NOT NULL DEFAULT '',
    done        INTEGER NOT NULL DEFAULT 0,   -- 0 未完成 / 1 已完成
    sort        INTEGER NOT NULL DEFAULT 0,   -- 排序权重（小的在前）
    done_by     TEXT NOT NULL DEFAULT '',
    done_at     TEXT NOT NULL DEFAULT '',
    created_by  TEXT NOT NULL DEFAULT '',
    parent_id   INTEGER NOT NULL DEFAULT 0,   -- 上级子事项 id（0 = 顶层）
    created_at  TEXT NOT NULL DEFAULT (datetime('now','localtime'))
);
CREATE INDEX IF NOT EXISTS idx_subtasks_card ON card_subtasks(card_id);
-- 注意：parent_id 的索引不能在 SCHEMA 里建 —— 老库还没有该列，
-- executescript(SCHEMA) 会因 "no such column" 中断整个初始化。
-- 索引统一在 init_db() 的 ALTER 之后创建。

-- 审计日志：登录/登出/各类操作（仅管理员可查）
CREATE TABLE IF NOT EXISTS audit_logs (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          TEXT NOT NULL DEFAULT (datetime('now','localtime')),
    username    TEXT NOT NULL DEFAULT '',   -- 操作账号
    ip          TEXT NOT NULL DEFAULT '',   -- 来源 IP
    action      TEXT NOT NULL DEFAULT '',   -- login/logout/view/create/update/delete/...
    target      TEXT NOT NULL DEFAULT '',   -- 操作对象（card_id / 成员名 / 小组名 ...）
    detail      TEXT NOT NULL DEFAULT '',   -- 操作详情
    result      TEXT NOT NULL DEFAULT 'success'  -- success / failed / denied
);
-- 登录失败计数（账号级）：失败 5 次冷却 180 秒，10 次锁定需 admin 重置
CREATE TABLE IF NOT EXISTS login_attempts (
    username      TEXT PRIMARY KEY,
    fail_count    INTEGER NOT NULL DEFAULT 0,      -- 累计连续失败次数
    last_fail_ts  REAL NOT NULL DEFAULT 0,         -- 最后一次失败的 unix 时间戳
    locked        INTEGER NOT NULL DEFAULT 0,      -- 1=已永久锁定，需 admin 重置
    last_ip       TEXT NOT NULL DEFAULT '',        -- 最后一次失败的来源 IP
    updated_at    TEXT NOT NULL DEFAULT (datetime('now','localtime'))
);
-- 全局键值配置（T-013b 登录页通知栏）：key=login_notice 存超级管理员配置的
-- 登录页通知文案；空 = 显示默认提示「账号由管理员分配…」
CREATE TABLE IF NOT EXISTS app_settings (
    key    TEXT PRIMARY KEY,
    value  TEXT NOT NULL DEFAULT ''
);
-- T-267i92：周报周级流程（发布 / 整合 / 归档 三环节骨架）
-- 审核链本身在 weekly_reports（行级 status），本表只承载**周级**的三个后续环节：
--   publish  发布（对外正式发布）
--   integrate 整合（汇总整合）
--   archive  归档（整周封存只读，复用 weekly_archive 标记）
-- 权限：仅中心文书（center_clerk）可写；其余角色只读。
CREATE TABLE IF NOT EXISTS weekly_week_flow (
    week        TEXT NOT NULL,
    step        TEXT NOT NULL,              -- 'publish' / 'integrate' / 'archive'
    status      TEXT NOT NULL DEFAULT 'pending',  -- pending 待办 / doing 进行中 / done 已完成
    done_by     TEXT NOT NULL DEFAULT '',
    done_at     TEXT NOT NULL DEFAULT '',
    remark      TEXT NOT NULL DEFAULT '',
    updated_at  TEXT NOT NULL DEFAULT (datetime('now','localtime')),
    PRIMARY KEY (week, step)
);

-- T-267i91：文本字段字数限制配置（超管统一配置，存库全局生效）
-- field_key 与 app/text_limits.py 的 TEXT_FIELD_DEFS 一致
-- max_len=0 表示无限制；min_len=0 表示无下限
CREATE TABLE IF NOT EXISTS text_field_limits (
    field_key TEXT PRIMARY KEY,
    max_len   INTEGER NOT NULL DEFAULT 0,
    min_len   INTEGER NOT NULL DEFAULT 0,
    updated_by TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL DEFAULT (datetime('now','localtime'))
);

-- 非看板数据的状态快照（T-013f）：登录通知/个人状态等每次变更各记一条
-- （旧值+新值+操作人），支持追踪历史与按条回滚。看板数据走数据库同步
-- 回滚.bat 的整库快照，两者互补。
CREATE TABLE IF NOT EXISTS state_history (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    scope       TEXT NOT NULL,             -- 'login_notice' / 'profile_status' / ...
    entity      TEXT NOT NULL DEFAULT '',  -- 归属主体：全局配置='global'；个人字段=用户名
    field       TEXT NOT NULL DEFAULT '',
    old_value   TEXT NOT NULL DEFAULT '',
    new_value   TEXT NOT NULL DEFAULT '',
    changed_by  TEXT NOT NULL DEFAULT '',
    changed_at  TEXT NOT NULL DEFAULT (datetime('now','localtime'))
);
-- 导出模板（2026-11-06 #80）：每用户独立；fields = 逗号分隔列 key，顺序 = 导出列序
CREATE TABLE IF NOT EXISTS export_templates (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    username    TEXT NOT NULL,
    name        TEXT NOT NULL,
    fields      TEXT NOT NULL,
    fmt         TEXT NOT NULL DEFAULT 'xlsx',      -- 导出版式（当前仅 xlsx）
    created_at  TEXT NOT NULL DEFAULT (datetime('now','localtime')),
    updated_at  TEXT NOT NULL DEFAULT (datetime('now','localtime'))
);
CREATE INDEX IF NOT EXISTS idx_exp_tpl_user ON export_templates(username);
-- 用户个人配置（T-0187）：置顶项 / 偏好设置等持久化入库（原 localStorage 分散存储）。
-- key 是配置命名空间（pins=置顶、dept_open=目录展开…），value 为 JSON 字符串——
-- 每类配置一个 key、内部结构自描述，新增偏好只加 key 不改表（可扩展）。
CREATE TABLE IF NOT EXISTS user_prefs (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    username    TEXT NOT NULL,
    key         TEXT NOT NULL,
    value       TEXT NOT NULL DEFAULT '{}',
    updated_at  TEXT NOT NULL DEFAULT (datetime('now','localtime')),
    UNIQUE(username, key)
);
CREATE INDEX IF NOT EXISTS idx_user_prefs_user ON user_prefs(username);
-- （T-250g）user_pref_snapshots 表已移除：偏好备份功能撤销（排序偏好 user_prefs.sort_cfg 保留）
-- 人员媒体历史（T-0191）：用户头像 / 个人照片的每次变更留档（旧值+新值+操作人），
-- 管理端可按条回滚 —— 误操作后一键恢复上一版本。数据本体仍在 users.avatar / users.photo
-- （data URL 入库，单文件部署无需额外资产目录）。
CREATE TABLE IF NOT EXISTS user_media_history (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    username    TEXT NOT NULL,                 -- 归属账号（users.username）
    field       TEXT NOT NULL,                 -- 'avatar' 头像 / 'photo' 个人照片
    old_value   TEXT NOT NULL DEFAULT '',      -- 变更前 data URL（空 = 原本没有）
    new_value   TEXT NOT NULL DEFAULT '',      -- 变更后 data URL（空 = 本次是清除）
    changed_by  TEXT NOT NULL DEFAULT '',      -- 操作人账号（本人上传或管理员代管）
    changed_at  TEXT NOT NULL DEFAULT (datetime('now','localtime'))
);
CREATE INDEX IF NOT EXISTS idx_user_media_hist ON user_media_history(username, field, id);
-- 人员媒体快照（T-0191）：全量备份当前所有账号的头像+照片
-- （data 为 {username:{avatar,photo}}，含空值 —— 回滚 = 整包忠实还原）；
-- 参照 user_pref_snapshots 范式：创建快照为显式手动动作，回滚不自动产生新快照。
CREATE TABLE IF NOT EXISTS user_media_snapshots (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    data        TEXT NOT NULL,
    note        TEXT NOT NULL DEFAULT '',
    created_by  TEXT NOT NULL DEFAULT '',
    created_at  TEXT NOT NULL DEFAULT (datetime('now','localtime'))
);
-- 登录页小精灵分区（T-0177）：上传图片按分区管理，随机仅在指定分区范围内选取。
-- 内置 386 张宝可梦精灵不入库（静态资源），以保留名 __builtin__ 虚拟分区参与选择。
CREATE TABLE IF NOT EXISTS pet_zones (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL UNIQUE,          -- 分区名（1~20 字，超管自定义）
    sort        INTEGER NOT NULL DEFAULT 0,    -- tab 展示顺序
    created_at  TEXT NOT NULL DEFAULT (datetime('now','localtime'))
);
-- 上传的小精灵图片：data URL 与头像同范式入库（单文件部署无需额外资产目录）；
-- sort 为分区内展示顺序（0 起连续），拖拽/置顶后整区重排持久化。
CREATE TABLE IF NOT EXISTS pet_images (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    zone        TEXT NOT NULL,                 -- 所属分区名（pet_zones.name）
    name        TEXT NOT NULL DEFAULT '',      -- 原文件名（仅展示用途，≤50 字）
    data        TEXT NOT NULL,                 -- 图片 data URL（裁切后 256×256 PNG）
    sort        INTEGER NOT NULL DEFAULT 0,
    created_by  TEXT NOT NULL DEFAULT '',
    created_at  TEXT NOT NULL DEFAULT (datetime('now','localtime'))
);
CREATE INDEX IF NOT EXISTS idx_pet_images_zone ON pet_images(zone, sort);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_logs(ts);
CREATE INDEX IF NOT EXISTS idx_audit_user ON audit_logs(username);
CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_logs(action);
"""

def _drop_description_columns(conn):
    """删除 org_nodes / workgroups 上的「职能说明」（description）遗留列。

    「职能说明」已从架构管理模块整体下线（表单、渲染、提交、接口模型全部清理），
    存量库里残留的列不再被任何代码读写，一并清掉以免留下死字段。
    仅当列存在时才执行，幂等；SQLite < 3.35 不支持 DROP COLUMN 时跳过（旧库兼容）。
    """
    for table in ('org_nodes', 'workgroups'):
        cols = [r[1] for r in conn.execute(f'PRAGMA table_info({table})').fetchall()]
        if 'description' not in cols:
            continue
        try:
            conn.execute(f'ALTER TABLE {table} DROP COLUMN description')
        except sqlite3.OperationalError:
            pass  # 老版本 SQLite 不支持 DROP COLUMN，保留空列（无任何读写，不影响运行）


def _migrate_schema(conn):
    """增量迁移（幂等，仅列缺失时执行）：
    1) boards 表增加自增 id 主键，board_id 保留为 UNIQUE 业务键继续关联 cards；
    2) board_config 重构为按 board_id 关联真实看板（UNIQUE(board_id)），
       原无 board_id 的抽象配置行直接丢弃（与真实看板脱节，本就是脏数据）；
    3) groups 表重命名为 workgroups，team_members.groups 重命名为 workgroups。
    注意：重建表会丢失原表的索引，下方已重新建回。"""
    # ---- boards：增加自增 id 主键 ----
    bcols = [r[1] for r in conn.execute('PRAGMA table_info(boards)').fetchall()]
    if 'id' not in bcols:
        conn.execute('ALTER TABLE boards RENAME TO boards_bak')
        conn.execute("""CREATE TABLE boards (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            board_id TEXT NOT NULL UNIQUE,
            board_name TEXT NOT NULL DEFAULT '',
            workspace_id TEXT NOT NULL DEFAULT '',
            owner TEXT NOT NULL DEFAULT '',
            sort INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL DEFAULT (datetime('now','localtime'))
        )""")
        conn.execute("""INSERT INTO boards (board_id, board_name, workspace_id, owner, sort, created_at)
                       SELECT board_id, board_name, workspace_id, owner, sort, created_at FROM boards_bak""")
        conn.execute('DROP TABLE boards_bak')
        conn.execute('CREATE INDEX IF NOT EXISTS idx_boards_sort ON boards(sort, board_id)')
    # ---- boards：#205ad 封存标记 + #205ad-bis-3 封存元数据 ----
    if 'archived' not in bcols:
        conn.execute('ALTER TABLE boards ADD COLUMN archived INTEGER NOT NULL DEFAULT 0')
    if 'archived_at' not in bcols:
        conn.execute('ALTER TABLE boards ADD COLUMN archived_at TEXT')
    if 'archived_by' not in bcols:
        conn.execute('ALTER TABLE boards ADD COLUMN archived_by TEXT')
    # ---- boards：#206 看板创建人（迁移 + 历史回填）----
    if 'creator' not in bcols:
        conn.execute("ALTER TABLE boards ADD COLUMN creator TEXT NOT NULL DEFAULT ''")
        # 回填策略：优先审计日志 board_create（target='看板 Bxxx'，含唯一看板 id）；
        # 无审计记录的看板回退 owner（boards.owner 在创建/复制时均写入操作者账号，
        # 是创建人的最佳历史近似）。异常（audit_logs 缺失等）不阻断迁移。
        try:
            import re as _re
            _cmap = {}
            for _t, _u in conn.execute(
                    "SELECT target, username FROM audit_logs WHERE action='board_create' ORDER BY id").fetchall():
                _mt = _re.search(r'(B\d{10,})', _t or '')
                if _mt:
                    _cmap[_mt.group(1)] = _u
            for _bid, _u in _cmap.items():
                conn.execute("UPDATE boards SET creator=? WHERE board_id=? AND IFNULL(creator,'')=''",
                             (_u, _bid))
            conn.execute("UPDATE boards SET creator=owner WHERE IFNULL(creator,'')='' AND IFNULL(owner,'')!=''")
        except Exception:
            pass
    # ---- board_config：重构为按 board_id 关联真实看板 ----
    ccols = [r[1] for r in conn.execute('PRAGMA table_info(board_config)').fetchall()]
    csql = (conn.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='board_config'")
                .fetchone() or [''])[0] or ''
    # 归属部门改为联动架构管理层级：
    #   1) 去掉 dept 的固定枚举 CHECK（部门集合随架构层级动态变化）
    #   2) 新增 dept_node_id 指向 org_nodes.id
    #   3) T-267i217：去掉 attr 的 CHECK（属性已下线，列只作空兼容占位）
    # 需要重建表时：CHECK 约束在 SQLite 中无法直接修改，只能建新表拷贝数据。
    need_rebuild = ('dept_node_id' not in ccols) or ('CHECK (dept IN' in csql) \
        or ('CHECK (attr IN' in csql)
    if 'board_id' not in ccols:
        conn.execute('ALTER TABLE board_config RENAME TO board_config_old')
        conn.execute("""CREATE TABLE board_config (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            board_id    TEXT NOT NULL DEFAULT '',
            dept        TEXT NOT NULL DEFAULT '',
            dept_node_id INTEGER NOT NULL DEFAULT 0,
            attr        TEXT NOT NULL DEFAULT '',
            status      TEXT NOT NULL DEFAULT '启用' CHECK (status IN ('启用','封存')),
            remark      TEXT NOT NULL DEFAULT '',
            created_at  TEXT NOT NULL DEFAULT (datetime('now','localtime')),
            collab_depts TEXT NOT NULL DEFAULT '',
            UNIQUE(board_id)
        )""")
        conn.execute('DROP TABLE board_config_old')
        conn.execute('CREATE INDEX IF NOT EXISTS idx_board_config_board ON board_config(board_id)')
    elif need_rebuild:
        # 保留原有行，仅放宽 dept 约束并补 dept_node_id
        conn.execute('ALTER TABLE board_config RENAME TO board_config_old')
        conn.execute("""CREATE TABLE board_config (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            board_id    TEXT NOT NULL DEFAULT '',
            dept        TEXT NOT NULL DEFAULT '',
            dept_node_id INTEGER NOT NULL DEFAULT 0,
            attr        TEXT NOT NULL DEFAULT '',
            status      TEXT NOT NULL DEFAULT '启用' CHECK (status IN ('启用','封存')),
            remark      TEXT NOT NULL DEFAULT '',
            created_at  TEXT NOT NULL DEFAULT (datetime('now','localtime')),
            collab_depts TEXT NOT NULL DEFAULT '',
            UNIQUE(board_id)
        )""")
        # 动态列拷贝：老库可能没有 collab_depts（后续 ALTER 补），逐列取交集
        _dst = ['id', 'board_id', 'dept', 'dept_node_id', 'attr', 'status', 'remark',
                'created_at', 'collab_depts']
        _ins = [c for c in _dst if c in ccols]
        conn.execute('INSERT INTO board_config (%s) SELECT %s FROM board_config_old'
                     % (','.join(_ins), ','.join(_ins)))
        conn.execute('DROP TABLE board_config_old')
        conn.execute('CREATE INDEX IF NOT EXISTS idx_board_config_board ON board_config(board_id)')
    # 索引统一在重建后补建（重建会丢索引）
    conn.execute('CREATE INDEX IF NOT EXISTS idx_board_config ON board_config(dept)')
    conn.execute('CREATE INDEX IF NOT EXISTS idx_board_config_dept ON board_config(dept_node_id)')
    # T-267i217：清空历史「属性」值（脏数据）—— 列保留为空兼容占位，应用层不再读写
    _acc = [r[1] for r in conn.execute('PRAGMA table_info(board_config)').fetchall()]
    if 'attr' in _acc:
        conn.execute("UPDATE board_config SET attr='' WHERE IFNULL(attr,'')<>''")

    # ---- groups -> workgroups（组织概念改为工作组，字段同步更名） ----
    tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
    if 'groups' in tables and 'workgroups' not in tables:
        conn.execute('''CREATE TABLE workgroups (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            parent_id INTEGER NOT NULL DEFAULT 0,
            leader TEXT NOT NULL DEFAULT '',
            function TEXT NOT NULL DEFAULT '',
            boards TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL DEFAULT (datetime('now','localtime')),
            UNIQUE(parent_id, name)
        )''')
        conn.execute('''INSERT INTO workgroups (id, name, parent_id, leader, function, boards, created_at)
                        SELECT id, name, parent_id, leader, function, boards, created_at FROM groups''')
        conn.execute('DROP TABLE groups')
    elif 'groups' in tables and 'workgroups' in tables:
        # 两个表同时存在：以 workgroups 为准，删除旧表
        conn.execute('DROP TABLE groups')

    # ---- 板块描述列（2026-11-09 #93）：旧库幂等加列 ----
    bcols = [r[1] for r in conn.execute('PRAGMA table_info(board_columns)').fetchall()]
    if bcols and 'description' not in bcols:
        conn.execute('ALTER TABLE board_columns ADD COLUMN description TEXT NOT NULL DEFAULT \'\'')
        conn.execute("UPDATE board_columns SET description='' WHERE description IS NULL")

    # ---- 板块类别（T-209 2026-11-24）：五大类别维度，必选，默认「年度重点工作」----
    # SQLite 的 ADD COLUMN 常量 DEFAULT 会**同时给存量行填上默认值** →
    # 已有 226 个板块自动回填「年度重点工作」，无需显式 UPDATE。
    if bcols and 'category' not in bcols:
        conn.execute("ALTER TABLE board_columns ADD COLUMN category TEXT NOT NULL DEFAULT '年度重点工作'")

    # ---- 板块结存（T-213 2026-11-24）：结存=板块级封存，不可见+不可编辑 ----
    #   与看板级封存（boards.archived）独立；结存板块不计入徽标 n/N。
    if bcols and 'sealed' not in bcols:
        conn.execute('ALTER TABLE board_columns ADD COLUMN sealed INTEGER NOT NULL DEFAULT 0')

    # ---- 逾期天数（T-191j 结算）：旧库幂等加列 ----
    # ⚠️ 不回填存量已完成行：系统未记录历史完成时间（completed 恒为空），
    #    按今天硬算会得到错误的「逾期 N 天」→ 存量 done 且有截止日的行保持 NULL（前端显示停用）。
    _ccols = [r[1] for r in conn.execute('PRAGMA table_info(cards)').fetchall()]
    if _ccols and 'overdue_days' not in _ccols:
        conn.execute('ALTER TABLE cards ADD COLUMN overdue_days INTEGER')
    if bcols and 'overdue_days' not in bcols:
        conn.execute('ALTER TABLE board_columns ADD COLUMN overdue_days INTEGER')

    # ---- 看板协作部门（T-013d）：逗号分隔的 org_nodes.id（dept 型）----
    #   仅中心级归属的看板可配；被选部门的负责人自动获得该看板可见权
    #   （纯可见、不进参与人名单、其余权限不变）
    cfcols = [r[1] for r in conn.execute('PRAGMA table_info(board_config)').fetchall()]
    if cfcols and 'collab_depts' not in cfcols:
        conn.execute('ALTER TABLE board_config ADD COLUMN collab_depts TEXT NOT NULL DEFAULT \'\'')

    # ---- users.active_seq（#110 单点登录）----
    ucols = [r[1] for r in conn.execute('PRAGMA table_info(users)').fetchall()]
    if 'active_seq' not in ucols:
        conn.execute('ALTER TABLE users ADD COLUMN active_seq INTEGER NOT NULL DEFAULT 0')
    if 'last_login_at' not in ucols:
        conn.execute("ALTER TABLE users ADD COLUMN last_login_at TEXT NOT NULL DEFAULT ''")
    if 'last_login_ip' not in ucols:
        conn.execute("ALTER TABLE users ADD COLUMN last_login_ip TEXT NOT NULL DEFAULT ''")

    # ---- team_members.groups -> team_members.workgroups ----
    tcols = [r[1] for r in conn.execute('PRAGMA table_info(team_members)').fetchall()]
    if 'groups' in tcols and 'workgroups' not in tcols:
        conn.execute('ALTER TABLE team_members ADD COLUMN workgroups TEXT NOT NULL DEFAULT ""')
        conn.execute('UPDATE team_members SET workgroups=groups')
        # 重建表以删除旧列 groups（SQLite 低版本不支持 DROP COLUMN）
        conn.execute('ALTER TABLE team_members RENAME TO team_members_bak')
        conn.execute('''CREATE TABLE team_members (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,
            workgroups TEXT NOT NULL DEFAULT '',
            account TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL DEFAULT (datetime('now','localtime'))
        )''')
        conn.execute('''INSERT INTO team_members (id, name, workgroups, account, created_at)
                        SELECT id, name, workgroups, account, created_at FROM team_members_bak''')
        conn.execute('DROP TABLE team_members_bak')
    # T-013c 离岗状态：'' = 在岗，'departed' = 离岗（各名单剔除、筛选不可见，
    #   历史数据不动；恢复在岗不自动回填名单）
    if 'status' not in tcols:
        conn.execute('ALTER TABLE team_members ADD COLUMN status TEXT NOT NULL DEFAULT \'\'')

    # ---- team_members.departments（#165 部门：个人界面/账号管理共用，前两级架构节点多选）----
    # 单一来源 = team_members.departments（逗号分隔节点名）；org_nodes.participants 由它强映射同步。
    tcols2 = [r[1] for r in conn.execute('PRAGMA table_info(team_members)').fetchall()]
    if 'departments' not in tcols2:
        conn.execute("ALTER TABLE team_members ADD COLUMN departments TEXT NOT NULL DEFAULT ''")

    # ---- 用户个人看板排序表（2026-11-09 #101）：旧库幂等建表 ----
    conn.execute('''CREATE TABLE IF NOT EXISTS user_board_sorts (
        username   TEXT NOT NULL,
        board_id   TEXT NOT NULL,
        pos        INTEGER NOT NULL DEFAULT 0,
        updated_at TEXT NOT NULL DEFAULT (datetime('now','localtime')),
        PRIMARY KEY (username, board_id)
    )''')

    # ---- T-224 综合看板配置按配置人员隔离：旧库（单配置表）迁移 ----
    # 旧表无 owner 列 → 备份改名 + 建新表 + 迁移：每份旧配置拆为
    # (dept, owner=updated_by) 的配置行 + 各追加成员的生效归属映射行。
    _syn_cols = [r[1] for r in conn.execute('PRAGMA table_info(syn_board_config)').fetchall()]
    if _syn_cols and 'owner' not in _syn_cols:
        conn.execute('ALTER TABLE syn_board_config RENAME TO syn_board_config_bak_t224')
        conn.execute('''CREATE TABLE IF NOT EXISTS syn_board_config (
            dept_node_id  INTEGER NOT NULL,
            owner         TEXT NOT NULL DEFAULT '',
            columns       TEXT NOT NULL DEFAULT '',
            extra_members TEXT NOT NULL DEFAULT '',
            updated_at    TEXT NOT NULL DEFAULT (datetime('now','localtime')),
            PRIMARY KEY (dept_node_id, owner)
        )''')
        conn.execute('''CREATE TABLE IF NOT EXISTS syn_config_member (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            dept_node_id  INTEGER NOT NULL,
            member        TEXT NOT NULL,
            owner         TEXT NOT NULL,
            created_at    TEXT NOT NULL DEFAULT (datetime('now','localtime')),
            UNIQUE (dept_node_id, member)
        )''')
        for r in conn.execute('SELECT dept_node_id, columns, extra_members, updated_by, updated_at '
                              'FROM syn_board_config_bak_t224').fetchall():
            owner = r[3] or '__legacy__'
            conn.execute("INSERT OR IGNORE INTO syn_board_config (dept_node_id, owner, columns, extra_members, updated_at) "
                         "VALUES (?,?,?,?,?)", (r[0], owner, r[1] or '', r[2] or '', r[4] or ''))
            for m in [x.strip() for x in (r[2] or '').split(',') if x.strip()]:
                conn.execute('INSERT OR IGNORE INTO syn_config_member (dept_node_id, member, owner) '
                             'VALUES (?,?,?)', (r[0], m, owner))
        conn.execute('DROP TABLE syn_board_config_bak_t224')

    # ---- 每周进展（T-215 2026-11-24）：旧库幂等建表 ----
    conn.execute('''CREATE TABLE IF NOT EXISTS card_week_progress (
        card_id     TEXT NOT NULL,
        week        TEXT NOT NULL,
        content     TEXT NOT NULL DEFAULT '',
        updated_by  TEXT NOT NULL DEFAULT '',
        updated_at  TEXT NOT NULL DEFAULT (datetime('now','localtime')),
        PRIMARY KEY (card_id, week)
    )''')

    # ---- 综合看板配置（T-211 2026-11-24）：部门级配置，幂等建表 ----
    #   columns       = 综合模式下展示的看板 board_id 白名单（逗号分隔；空 = 该部门全部看板）
    #   extra_members = 追加可见人员账号（逗号分隔；默认可见 = 部门长/总经理/中心负责人/管理员/超管，
    #                   追加人员不可见【综合配置】按钮）
    #   旧库缺表时自动创建（无存量数据需迁移）
    # T-224（2026-11-25）：配置按**配置人员**维度固化隔离 —— PK(dept_node_id, owner)，
    # 每位配置人员对同一部门各自拥有一份配置，互不可见、互不覆盖。
    conn.execute('''CREATE TABLE IF NOT EXISTS syn_board_config (
        dept_node_id  INTEGER NOT NULL,
        owner         TEXT NOT NULL DEFAULT '',
        columns       TEXT NOT NULL DEFAULT '',
        extra_members TEXT NOT NULL DEFAULT '',
        updated_at    TEXT NOT NULL DEFAULT (datetime('now','localtime')),
        PRIMARY KEY (dept_node_id, owner)
    )''')
    # T-224：追加成员的**生效配置归属**（先到先得）—— member 沿用追加自己的
    # 配置人员的配置；UNIQUE(dept_node_id, member) 保证一人一部门只有一份生效配置。
    conn.execute('''CREATE TABLE IF NOT EXISTS syn_config_member (
        id            INTEGER PRIMARY KEY AUTOINCREMENT,
        dept_node_id  INTEGER NOT NULL,
        member        TEXT NOT NULL,
        owner         TEXT NOT NULL,
        created_at    TEXT NOT NULL DEFAULT (datetime('now','localtime')),
        UNIQUE (dept_node_id, member)
    )''')
    # T-225：追加邀请（同一成员被多位发起人选择时，由成员自行确认/拒绝）
    # status: pending（待处理）/ confirmed（已确认，归属切换）/ rejected（已拒绝，发起人结果保持为空）
    conn.execute('''CREATE TABLE IF NOT EXISTS syn_config_invite (
        id            INTEGER PRIMARY KEY AUTOINCREMENT,
        dept_node_id  INTEGER NOT NULL,
        member        TEXT NOT NULL,
        owner         TEXT NOT NULL,
        status        TEXT NOT NULL DEFAULT 'pending',
        created_at    TEXT NOT NULL DEFAULT (datetime('now','localtime')),
        decided_at    TEXT,
        UNIQUE (dept_node_id, member, owner)
    )''')
    # T-225：追加邀请（同一成员被多位发起人选择时，由成员自行确认/拒绝）
    # status: pending（待处理）/ confirmed（已确认，归属切换）/ rejected（已拒绝，发起人结果保持为空）
    conn.execute('''CREATE TABLE IF NOT EXISTS syn_config_invite (
        id            INTEGER PRIMARY KEY AUTOINCREMENT,
        dept_node_id  INTEGER NOT NULL,
        member        TEXT NOT NULL,
        owner         TEXT NOT NULL,
        status        TEXT NOT NULL DEFAULT 'pending',
        created_at    TEXT NOT NULL DEFAULT (datetime('now','localtime')),
        decided_at    TEXT,
        UNIQUE (dept_node_id, member, owner)
    )''')
    # T-233（2026-11-25 用户需求）：邀请补 scheme_id —— 记录发起邀请时的目标方案，
    # 成员确认后加入该方案的 extra_members（缺省/旧邀请 → 发起人的外部显示方案）。
    _inv_cols = [r[1] for r in conn.execute('PRAGMA table_info(syn_config_invite)').fetchall()]
    if 'scheme_id' not in _inv_cols:
        conn.execute('ALTER TABLE syn_config_invite ADD COLUMN scheme_id INTEGER')
    # T-233：多方案表 —— 同一配置人名下每个架构可持续配置多个方案（各自板块白名单
    # + 追加人员），is_display=1 的「外部显示方案」在点击【综合看板】时生效。
    # 校验约束（实现于保存端点）：同一 (dept_node_id, owner) 内方案名唯一；
    # 同一追加人员只能适配一个方案（防配置冲突）。
    conn.execute('''CREATE TABLE IF NOT EXISTS syn_scheme (
        id            INTEGER PRIMARY KEY AUTOINCREMENT,
        dept_node_id  INTEGER NOT NULL,
        owner         TEXT NOT NULL,
        name          TEXT NOT NULL DEFAULT '',
        columns       TEXT NOT NULL DEFAULT '',
        extra_members TEXT NOT NULL DEFAULT '',
        is_display    INTEGER NOT NULL DEFAULT 0,
        updated_at    TEXT NOT NULL DEFAULT (datetime('now','localtime')),
        UNIQUE (dept_node_id, owner, name)
    )''')
    # 迁移（幂等）：syn_board_config 每份存量配置 → 「默认方案」（标记外部显示）。
    # syn_board_config 保留为历史存档，此后综合配置读写全部走 syn_scheme。
    conn.execute('''INSERT INTO syn_scheme (dept_node_id, owner, name, columns, extra_members, is_display)
        SELECT dept_node_id, owner, '默认方案', columns, extra_members, 1 FROM syn_board_config
        WHERE NOT EXISTS (SELECT 1 FROM syn_scheme s
                          WHERE s.dept_node_id=syn_board_config.dept_node_id
                            AND s.owner=syn_board_config.owner)''')
    # T-235（2026-11-25 用户需求1）：用户的**方案接收/选择态** —— 每个用户对同一
    # 架构可接收多个方案（不同发起人邀请），并可逐方案选择「适用(active)/退出(exited)」。
    # 视图口径：active 方案的白名单并集；无任何行时回落 syn_config_member 旧归属路径。
    conn.execute('''CREATE TABLE IF NOT EXISTS syn_scheme_member (
        dept_node_id  INTEGER NOT NULL,
        username      TEXT NOT NULL,
        scheme_id     INTEGER NOT NULL,
        status        TEXT NOT NULL DEFAULT 'active',
        updated_at    TEXT NOT NULL DEFAULT (datetime('now','localtime')),
        PRIMARY KEY (dept_node_id, username, scheme_id)
    )''')

def _migrate_org(conn):
    """组织架构迁移：workgroups（层级 + 单个 leader + 成员分号串）
    → org_nodes（带类型的节点树） + org_roles（岗位定义） + org_appointments（任职关系）。

    幂等策略：
      1) 岗位定义用 INSERT OR IGNORE 补齐（org_roles 有 UNIQUE(node_type,role_key)）。
      2) 存量节点转换只在「org_nodes 中不存在同名锚点节点」时进行。
      3) 任职关系用 INSERT OR IGNORE（表上有 UNIQUE(node_id,member_id,role_key)）。

    节点类型推断（基于旧层级 + 是否含子节点）：
      parent_id=0            → center（中心）
      有子节点                → dept（部门）
      叶子节点                → group（常规小组）
    专项小组（special）旧库里不存在，全部由新接口创建。
    """
    # ---------- 1) 岗位定义 ----------
    # unique_slot=1 的岗位在一个节点内至多一人（DB partial unique index 强制）
    # unique_slot=0 的岗位可多人（组员 / 骨干）
    ROLE_DEFS = [
        # (node_type, role_key, role_name, unique_slot, sort)
        ('center',  'center_head',    '中心负责人', 1, 1),
        ('center',  'gm',             '总经理',     1, 2),
        ('center',  'center_backbone','中心骨干',   0, 3),
        ('center',  'center_clerk',   '中心文书',   1, 4),   # T-250 周报集成：中心负责人/总经理指定
        ('dept',    'dept_head',      '部门长',     1, 1),
        ('dept',    'dept_backbone',  '部门骨干',   0, 2),
        ('dept',    'dept_clerk',     '部门文书',   1, 3),   # T-250 周报集成：部门长指定
        ('group',   'group_leader',   '组长',       1, 1),
        ('group',   'member',         '组员',       0, 2),
        ('special', 'group_leader',   '组长',       1, 1),
        ('special', 'member',         '组员',       0, 2),
    ]
    for nt, rk, rn, us, so in ROLE_DEFS:
        conn.execute('INSERT OR IGNORE INTO org_roles (node_type, role_key, role_name, unique_slot, sort)'
                     ' VALUES (?,?,?,?,?)', (nt, rk, rn, us, so))

    # ---------- 2) 节点转换 ----------
    wgs = [dict(zip(('id', 'name', 'parent_id', 'leader', 'function'), r))
           for r in conn.execute('SELECT id, name, parent_id, leader, function'
                                 ' FROM workgroups ORDER BY id')]
    if not wgs:
        return
    # 有子节点者 = 部门
    has_child = set(r['parent_id'] for r in wgs if r['parent_id'])
    existing = set(r[0] for r in conn.execute('SELECT id FROM org_nodes'))
    # 先算出「中心」节点的 id 集合：parent_id=0 的即中心
    center_wg_ids = set(r['id'] for r in wgs if r['parent_id'] == 0)

    def _node_type(w):
        """类型推断（依据业务层级：中心 → 部门 → 常规小组）：
          parent_id=0            → center
          挂在中心下            → dept   （部门可能还没有子组，不能因「是叶子」就判成 group）
          挂在部门下 / 其他      → group
        """
        if w['parent_id'] == 0:
            return 'center'
        if w['parent_id'] in center_wg_ids:
            return 'dept'
        return 'group'

    # workgroups.id → org_nodes.id 的映射（迁移后要用）
    id_map = {}
    for w in wgs:
        row = conn.execute('SELECT id FROM org_nodes WHERE name=? AND parent_id=?',
                           (w['name'], 0 if w['parent_id'] == 0 else -1)).fetchone()
        if row:
            id_map[w['id']] = row[0]
            continue
        # 找同名的既有节点（按 wg_id 关联最准）
        row = conn.execute('SELECT id FROM org_nodes WHERE wg_id=?', (w['id'],)).fetchone()
        if row:
            id_map[w['id']] = row[0]
            # T-267i202（用户 2026-12-07）：**保留既有「专项小组」类型** ——
            #   _node_type() 只能从旧层级推断 center/dept/group；专项小组（special）
            #   由新接口创建，若每次启动都被这里覆盖回 group，属静默数据损坏
            #   （实测：17:12 创建的「统筹（专项小组）」重启后变成常规小组）。
            _cur_nt = conn.execute('SELECT node_type FROM org_nodes WHERE id=?',
                                   (row[0],)).fetchone()
            _nt = _node_type(w)
            if _cur_nt and _cur_nt[0] == 'special':
                _nt = 'special'
            conn.execute('UPDATE org_nodes SET name=?, node_type=?, is_anchor=1,'
                         ' function=? WHERE id=?',
                         (w['name'], _nt, w['function'] or '', row[0]))
            continue
        # 新建：父级先建（按 parent_id 递增顺序，父 id 更小）
        pid = id_map.get(w['parent_id'], 0)
        cur = conn.execute('INSERT INTO org_nodes (name, node_type, parent_id, wg_id, is_anchor,'
                            ' function) VALUES (?,?,?,?,1,?)',
                            (w['name'], _node_type(w), pid, w['id'], w['function'] or ''))
        id_map[w['id']] = cur.lastrowid
        existing.add(cur.lastrowid)

    # ---------- 3) 任职关系转换 ----------
    # 🔴 2026-11-17 #130（用户复现两次后定案）：任职回填**只在 org_appointments 为空时**
    #    （= 旧库首次迁移）执行一次。原实现「每次启动都 INSERT OR IGNORE」——
    #    INSERT OR IGNORE 只挡「已存在」，挡不住「用户已删除」：架构管理里删掉的
    #    组长/组员，只要 legacy 源（workgroups.leader / team_members.workgroups 串）
    #    仍挂着，下次服务重启（每次 sync --prod 都会）就被回填复活。
    #    迁移完成后 org_appointments 是**唯一权威源**，legacy 表/字段只作写回兼容视图，
    #    不再作为回填数据源。
    acnt = conn.execute('SELECT COUNT(*) FROM org_appointments').fetchone()[0]
    if acnt == 0:
        # 3a) leader → 唯一槽位岗位
        LEADER_ROLE = {'center': 'center_head', 'dept': 'dept_head', 'group': 'group_leader',
                       'special': 'group_leader'}
        for w in wgs:
            leader = (w['leader'] or '').strip()
            if not leader:
                continue
            m = conn.execute('SELECT id FROM team_members WHERE name=?', (leader,)).fetchone()
            if not m:
                continue
            nid = id_map.get(w['id'])
            if not nid:
                continue
            nt = conn.execute('SELECT node_type FROM org_nodes WHERE id=?', (nid,)).fetchone()[0]
            conn.execute('INSERT OR IGNORE INTO org_appointments (node_id, member_id, role_key, is_primary)'
                         ' VALUES (?,?,?,1)', (nid, m[0], LEADER_ROLE.get(nt, 'group_leader')))

        # 3b) team_members.workgroups（分号串）→ 组员任职
        # 只挂到「常规小组 / 专项小组」节点；部门与中心的成员归属由下级组传导。
        for m in conn.execute('SELECT id, name, workgroups FROM team_members'):
            m = dict(zip(('id', 'name', 'workgroups'), m))
            names = [x.strip() for x in (m['workgroups'] or '').split(';') if x.strip()]
            for nm in names:
                nid = None
                for w in wgs:
                    if w['name'] != nm:
                        continue
                    nt = conn.execute('SELECT node_type FROM org_nodes WHERE id=?',
                                      (id_map.get(w['id'], 0),)).fetchone()
                    if nt and nt[0] in ('group', 'special'):
                        nid = id_map[w['id']]
                    break
                if not nid:
                    continue
                # 该成员若是此组组长，则不再重复挂「组员」
                is_leader = conn.execute('SELECT 1 FROM org_appointments WHERE node_id=? AND member_id=?'
                                         ' AND role_key=?', (nid, m['id'], 'group_leader')).fetchone()
                if is_leader:
                    continue
                conn.execute('INSERT OR IGNORE INTO org_appointments (node_id, member_id, role_key, is_primary)'
                             ' VALUES (?,?,?,0)', (nid, m['id'], 'member'))


def _backfill_week_no(conn):
    """老数据回填「周数」维度（自然周：周一~周日，格式「2026年第41周」）。

    按创建日期所属周计算；归属年用 ISO-8601 规则（该周周四所在年份），
    与 Excel / ISO 周编号一致。只补空值，幂等可重复执行。
    """
    import datetime as _dt
    rows = conn.execute("SELECT card_id, created FROM cards "
                         "WHERE (week_no IS NULL OR week_no='') "
                         "AND created IS NOT NULL AND created<>''").fetchall()
    if not rows:
        return
    upd = []
    for card_id, created in rows:
        m = re.match(r'^(\d{4})-(\d{1,2})-(\d{1,2})', str(created or '').strip())
        if not m:
            continue
        try:
            d = _dt.date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
        except ValueError:
            continue
        iso = d.isocalendar()
        upd.append(('%d年第%d周' % (iso[0], iso[1]), card_id))
    if upd:
        conn.executemany('UPDATE cards SET week_no=? WHERE card_id=?', upd)


def init_db(force_import=False):
    conn = sqlite3.connect(DB_FILE)
    conn.executescript(SCHEMA)
    _migrate_schema(conn)
    # T-250 周报集成：ux_org_unique_slot 索引扩入文书岗位（幂等——旧索引 WHERE 缺 clerk 则重建）
    _ix = conn.execute("SELECT sql FROM sqlite_master WHERE name='ux_org_unique_slot'").fetchone()
    if _ix and 'clerk' not in (_ix[0] or ''):
        conn.execute('DROP INDEX IF EXISTS ux_org_unique_slot')
        conn.execute("""CREATE UNIQUE INDEX ux_org_unique_slot
            ON org_appointments(node_id, role_key)
            WHERE role_key IN ('center_head','gm','center_clerk','dept_head','dept_clerk','group_leader')""")
    # T-250d：weekly_report_items 补 src_card 列（跳转导航；幂等）
    wcols = [r[1] for r in conn.execute('PRAGMA table_info(weekly_report_items)').fetchall()]
    if wcols and 'src_card' not in wcols:
        conn.execute("ALTER TABLE weekly_report_items ADD COLUMN src_card TEXT NOT NULL DEFAULT ''")
    # T-250o：补 src_name 列（集成来源人——上级集成下级周报时标注该行来自谁；幂等）
    if wcols and 'src_name' not in wcols:
        conn.execute("ALTER TABLE weekly_report_items ADD COLUMN src_name TEXT NOT NULL DEFAULT ''")
    # T-250z：补 src_grp 列（行来源组标记：p1=拉取事项 / p2=追加拉取 / a1=集成下级 / a2=追加集成；幂等）
    if wcols and 'src_grp' not in wcols:
        conn.execute("ALTER TABLE weekly_report_items ADD COLUMN src_grp TEXT NOT NULL DEFAULT ''")
    # ── T-267i244（2026-12-09）：消息弹窗 —— 重要通知登录后要**弹窗同步**，不能只躺在通知里 ──
    #   need_popup=1：需要弹窗（协同邀请结果 / 总经理·中心负责人的 @）；popup_at：已弹时间（只弹一次）
    mcols = [r[1] for r in conn.execute('PRAGMA table_info(messages)').fetchall()]
    if mcols and 'need_popup' not in mcols:
        conn.execute('ALTER TABLE messages ADD COLUMN need_popup INTEGER NOT NULL DEFAULT 0')
    if mcols and 'popup_at' not in mcols:
        conn.execute("ALTER TABLE messages ADD COLUMN popup_at TEXT NOT NULL DEFAULT ''")
    # 存量补齐：未读的「总经理 / 中心负责人 @」补弹窗标记（首次登录即弹，弹过即不再弹）
    conn.execute("""UPDATE messages SET need_popup=1
                    WHERE kind='mention' AND read_at='' AND IFNULL(popup_at,'')=''
                      AND sender IN (SELECT m.account FROM org_appointments a
                                     JOIN team_members m ON m.id=a.member_id
                                     WHERE a.role_key IN ('gm','center_head'))""")
    # T-267i244-bis：历史协同邀请正文里的账号名（如「admin 邀请你…」）改成「管理员」，
    #   与新的显示口径一致（只替换「账号 + 空格 + 邀请」这一前缀，保留「邀请」二字；幂等）
    for _acc, in conn.execute("""SELECT DISTINCT g.sender FROM messages g
                                   LEFT JOIN team_members m ON m.account=g.sender
                                   LEFT JOIN users u ON u.username=g.sender
                                   WHERE IFNULL(m.name,'')='' AND u.role='admin'""").fetchall():
        conn.execute("""UPDATE messages SET content=REPLACE(content, ?, '管理员 邀请')
                        WHERE sender=? AND kind='board_collab_invite'""",
                     (_acc + ' 邀请', _acc))
    # T-267i244-quater（用户 2026-12-09）：邀请文案精简 —— 去掉「（你的组长也需同意）」「（本人也需同意）」
    for _old, in [('（需你与你的组长都同意）',), ('（需你与本人同意）',)]:
        conn.execute("""UPDATE messages SET content=REPLACE(content, ?, '，需你同意')
                        WHERE kind='board_collab_invite'""", (_old,))
    # ── T-267i238（2026-12-08）：看板跨组协同人员 + 邀请审批（幂等）──
    bcols = [r[1] for r in conn.execute('PRAGMA table_info(boards)').fetchall()]
    if bcols and 'collab_accounts' not in bcols:
        conn.execute("ALTER TABLE boards ADD COLUMN collab_accounts TEXT NOT NULL DEFAULT ''")
    conn.execute('''CREATE TABLE IF NOT EXISTS board_collab_invites (
        id             INTEGER PRIMARY KEY AUTOINCREMENT,
        board_id       TEXT NOT NULL,
        invitee        TEXT NOT NULL,                 -- 被邀请人账号
        leader         TEXT NOT NULL DEFAULT '',      -- 被邀请人所在组组长账号（第二审批人）
        inviter        TEXT NOT NULL DEFAULT '',      -- 邀请人账号（看板负责人/部门长）
        status_invitee TEXT NOT NULL DEFAULT 'pending',  -- pending/approved/rejected/cancelled/revoked
        status_leader  TEXT NOT NULL DEFAULT 'pending',
        created_at     TEXT NOT NULL DEFAULT '',
        updated_at     TEXT NOT NULL DEFAULT ''
    )''')
    # T-267i244-ter：修复历史不一致 —— 看板解绑时协同名单已清空，但邀请记录仍停在 approved，
    #   重新绑定后会被当成「已加入协同」而无法再邀请（表现为「已加入协同却没显示」）→ 统一置 revoked（行保留可追溯）
    for _iid, _bid, _invitee, _collab in conn.execute(
            """SELECT i.id, i.board_id, i.invitee, IFNULL(b.collab_accounts,'')
               FROM board_collab_invites i LEFT JOIN boards b ON b.board_id=i.board_id
               WHERE i.status_invitee='approved' AND i.status_leader='approved'""").fetchall():
        _accs = [x.strip() for x in (_collab or '').split(',') if x.strip()]
        if _invitee not in _accs:
            conn.execute("""UPDATE board_collab_invites
                            SET status_invitee='revoked', status_leader='revoked',
                                updated_at=datetime('now','localtime') WHERE id=?""", (_iid,))
    # ── T-263 历史周报调整：weekly_archive 周归档标记表（幂等）──
    conn.execute('''CREATE TABLE IF NOT EXISTS weekly_archive (
        week        TEXT PRIMARY KEY,                -- 归档周「2026年第48周」
        archived_at TEXT NOT NULL DEFAULT '',
        archived_by TEXT NOT NULL DEFAULT ''
    )''')
    # ── T-263：weekly_reports 加 title 列 + 多草稿（同一周同人多份草稿）→ 重建表去掉 UNIQUE(week,username,level) ──
    _wr_sql = conn.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='weekly_reports'").fetchone()
    _wr_cols = [r[1] for r in conn.execute('PRAGMA table_info(weekly_reports)').fetchall()]
    if _wr_cols and 'title' not in _wr_cols:
        conn.execute("ALTER TABLE weekly_reports ADD COLUMN title TEXT NOT NULL DEFAULT ''")
    if _wr_sql and 'UNIQUE' in (_wr_sql[0] or ''):
        # 重建：去 UNIQUE（同周同人同层级允许多份草稿行），保留自增 id 与全部数据
        conn.execute('''CREATE TABLE weekly_reports_t263 (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            week         TEXT NOT NULL,
            username     TEXT NOT NULL,
            name         TEXT NOT NULL DEFAULT '',
            level        INTEGER NOT NULL DEFAULT 1,
            role_key     TEXT NOT NULL DEFAULT '',
            node_id      INTEGER NOT NULL DEFAULT 0,
            status       TEXT NOT NULL DEFAULT 'draft', -- draft草稿/rejected打回/submitted已提交/reviewed已审核/archived归档
            content      TEXT NOT NULL DEFAULT '{}',
            extras       TEXT NOT NULL DEFAULT '',
            title        TEXT NOT NULL DEFAULT '',      -- 显示名：2026年第48周 / 2026年第48周-草稿1
            submitted_at TEXT NOT NULL DEFAULT '',
            updated_at   TEXT NOT NULL DEFAULT ''
        )''')
        conn.execute('''INSERT INTO weekly_reports_t263
                        (id,week,username,name,level,role_key,node_id,status,content,extras,submitted_at,updated_at)
                        SELECT id,week,username,name,level,role_key,node_id,status,content,extras,submitted_at,updated_at
                        FROM weekly_reports''')
        conn.execute('DROP TABLE weekly_reports')
        conn.execute('ALTER TABLE weekly_reports_t263 RENAME TO weekly_reports')
    # 回填显示名：草稿/打回 = 周-草稿N（同人同周按 id 序编号），正式件（已提交/已审核/归档）= 周
    conn.execute('''UPDATE weekly_reports SET title = week || '-草稿' || (
                        SELECT COUNT(*) FROM weekly_reports w2
                        WHERE w2.week = weekly_reports.week AND w2.username = weekly_reports.username
                          AND w2.status IN ('draft','rejected') AND w2.id <= weekly_reports.id)
                    WHERE status IN ('draft','rejected') AND IFNULL(title,'') = '' ''')
    conn.execute("UPDATE weekly_reports SET title = week WHERE IFNULL(title,'') = ''")
    # 个人界面：users 表补 avatar / photo / status_text 列（幂等）
    ucols = [r[1] for r in conn.execute('PRAGMA table_info(users)').fetchall()]
    if 'avatar' not in ucols:
        conn.execute("ALTER TABLE users ADD COLUMN avatar TEXT NOT NULL DEFAULT ''")
    if 'photo' not in ucols:
        conn.execute("ALTER TABLE users ADD COLUMN photo TEXT NOT NULL DEFAULT ''")
    if 'status_text' not in ucols:
        conn.execute("ALTER TABLE users ADD COLUMN status_text TEXT NOT NULL DEFAULT ''")
    # 个人界面基本信息（2026-11-10 #152）：性别/入司时间/出生日期/籍贯/手机/政治面貌（幂等）
    for col in ('gender', 'hire_date', 'birth_date', 'native_province', 'native_city',
                'phone', 'political_status'):
        if col not in ucols:
            conn.execute("ALTER TABLE users ADD COLUMN %s TEXT NOT NULL DEFAULT ''" % col)
    # 工号（2026-11-10 #153）：人员资料导入的真实工号，作为「ID」列的展示值（幂等）
    tcols = [r[1] for r in conn.execute('PRAGMA table_info(team_members)').fetchall()]
    if 'emp_no' not in tcols:
        conn.execute("ALTER TABLE team_members ADD COLUMN emp_no TEXT NOT NULL DEFAULT ''")
    # 兼容旧库：cards 缺 parent_id 列时补上
    cols = [r[1] for r in conn.execute('PRAGMA table_info(cards)').fetchall()]
    if 'parent_id' not in cols:
        conn.execute("ALTER TABLE cards ADD COLUMN parent_id TEXT NOT NULL DEFAULT ''")
        conn.execute('CREATE INDEX IF NOT EXISTS idx_cards_parent ON cards(parent_id)')
    # 事项置顶：作用域为所在板块内部
    if 'pinned' not in cols:
        conn.execute('ALTER TABLE cards ADD COLUMN pinned INTEGER NOT NULL DEFAULT 0')
        conn.execute('CREATE INDEX IF NOT EXISTS idx_cards_pinned ON cards(pinned)')
    # 周数维度（自然周：周一~周日，格式「2026年第41周」）：主事项与子事项共用 cards 表
    if 'week_no' not in cols:
        conn.execute("ALTER TABLE cards ADD COLUMN week_no TEXT NOT NULL DEFAULT ''")
    # 复制来源：标识本条是副本（空 = 非副本）
    if 'copy_from' not in cols:
        conn.execute("ALTER TABLE cards ADD COLUMN copy_from TEXT NOT NULL DEFAULT ''")
    # 老数据回填周数：按创建日期所属自然周（幂等，只补空值）
    _backfill_week_no(conn)
    # 板块/看板的副本标识
    bcols2 = [r[1] for r in conn.execute('PRAGMA table_info(board_columns)').fetchall()]
    if 'copy_from' not in bcols2:
        conn.execute("ALTER TABLE board_columns ADD COLUMN copy_from TEXT NOT NULL DEFAULT ''")
    bdcols = [r[1] for r in conn.execute('PRAGMA table_info(boards)').fetchall()]
    if 'copy_from' not in bdcols:
        conn.execute("ALTER TABLE boards ADD COLUMN copy_from TEXT NOT NULL DEFAULT ''")
    # 子事项层级：parent_id 指向同卡片下的另一个子事项，0 表示顶层
    scols = [r[1] for r in conn.execute('PRAGMA table_info(card_subtasks)').fetchall()]
    if 'parent_id' not in scols:
        conn.execute('ALTER TABLE card_subtasks ADD COLUMN parent_id INTEGER NOT NULL DEFAULT 0')
    # 板块归属年份：老库补列（新增列的索引不能写进 SCHEMA，必须放在 ALTER 之后）
    bcols = [r[1] for r in conn.execute('PRAGMA table_info(board_columns)').fetchall()]
    if 'year' not in bcols:
        conn.execute("ALTER TABLE board_columns ADD COLUMN year TEXT NOT NULL DEFAULT ''")
    # ---- ACL：负责人 / 参与人（2026-11-02）----
    # 看板（boards）与板块（board_columns）各自带 ACL：
    #   owner         负责人（单个账号）
    #   participants  参与人（逗号分隔的账号）
    # 判定语义：**该层级未配置任何 ACL（owner 与 participants 皆空）→ 不额外收窄**；
    # 一旦配置 → 仅 owner / participants 命中者可见。
    # ⚠️ 这两列是**增量补列**，不能写进上面的 CREATE TABLE（老库不会重跑建表）。
    if 'participants' not in bdcols:
        conn.execute("ALTER TABLE boards ADD COLUMN participants TEXT NOT NULL DEFAULT ''")
    if 'owner' not in bcols:
        conn.execute("ALTER TABLE board_columns ADD COLUMN owner TEXT NOT NULL DEFAULT ''")
    if 'participants' not in bcols:
        conn.execute("ALTER TABLE board_columns ADD COLUMN participants TEXT NOT NULL DEFAULT ''")
    # 板块「完成情况」（2026-11-04 需求3）：负责人手动标记的完成状态
    if 'completion' not in bcols:
        conn.execute("ALTER TABLE board_columns ADD COLUMN completion TEXT NOT NULL DEFAULT 'open'")
    # 板块截止日期（T-0188 倒计时）：YYYY-MM-DD，空 = 未设置（倒计时列显示 —）
    if 'due_date' not in bcols:
        conn.execute("ALTER TABLE board_columns ADD COLUMN due_date TEXT NOT NULL DEFAULT ''")
    # ---- 板块评论 / 板块待办（T-0188）：板块浏览界面的两个功能模块 ----
    # 评论 = 板块级讨论（可见即可评，与 T-013d 口径一致）；待办 = 板块级清单。
    # ⚠️ 独立成表而非复用 comments/card_subtasks：那两张表的主键维度是 card_id，
    #    板块没有 card_id，塞伪 ID 会污染事项侧的统计与级联删除。
    conn.execute('''CREATE TABLE IF NOT EXISTS column_comments (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        col_key     TEXT NOT NULL,
        username    TEXT NOT NULL,
        content     TEXT NOT NULL,
        mentions    TEXT NOT NULL DEFAULT '',
        created_at  TEXT NOT NULL DEFAULT (datetime('now','localtime'))
    )''')
    conn.execute('CREATE INDEX IF NOT EXISTS idx_col_cmt ON column_comments(col_key, id)')
    # @ 提及（2026-11-13）：存量库补列（与 comments.mentions 同款迁移）
    _ccols = [r[1] for r in conn.execute('PRAGMA table_info(column_comments)').fetchall()]
    if 'mentions' not in _ccols:
        conn.execute("ALTER TABLE column_comments ADD COLUMN mentions TEXT NOT NULL DEFAULT ''")
    conn.execute('''CREATE TABLE IF NOT EXISTS column_actions (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        col_key     TEXT NOT NULL,
        username    TEXT NOT NULL,
        action      TEXT NOT NULL,        -- create/update/delete/pin/comment/todo_add/...
        detail      TEXT NOT NULL DEFAULT '',
        created_at  TEXT NOT NULL DEFAULT (datetime('now','localtime'))
    )''')
    conn.execute('CREATE INDEX IF NOT EXISTS idx_col_act ON column_actions(col_key, id)')
    conn.execute('''CREATE TABLE IF NOT EXISTS column_todos (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        col_key     TEXT NOT NULL,
        name        TEXT NOT NULL,
        done        INTEGER NOT NULL DEFAULT 0,
        sort        INTEGER NOT NULL DEFAULT 0,
        created_by  TEXT NOT NULL DEFAULT '',
        created_at  TEXT NOT NULL DEFAULT (datetime('now','localtime'))
    )''')
    conn.execute('CREATE INDEX IF NOT EXISTS idx_col_todo ON column_todos(col_key, sort, id)')
    # ---- 分级权限模型（2026-11-02）----
    # 四层资源统一记录「负责人 + 参与人集合」：
    #   架构 org_nodes.owner / .participants
    #   看板 boards.owner / .participants
    #   板块 board_columns.owner / .participants
    #   事项 cards.owner（负责人）/ cards.cc（参与人）
    # ⚠️ org_nodes 的两列是**增量补列**（老库不会重跑建表）。
    ocols = [r[1] for r in conn.execute('PRAGMA table_info(org_nodes)').fetchall()]
    if 'owner' not in ocols:
        conn.execute("ALTER TABLE org_nodes ADD COLUMN owner TEXT NOT NULL DEFAULT ''")
    if 'participants' not in ocols:
        conn.execute("ALTER TABLE org_nodes ADD COLUMN participants TEXT NOT NULL DEFAULT ''")
    # 索引：权限判定要按节点查负责人/参与人
    conn.execute("CREATE INDEX IF NOT EXISTS idx_org_nodes_owner ON org_nodes(owner)")
    # ---- org_nodes：软删除标记（T-267i115 用户 2026-12-04）----
    #   删除节点改为**软删除**：标记 deleted=1，任职/workgroups/看板归属全部保留，
    #   树与各类列表按 IFNULL(deleted,0)=0 过滤；数据可原样恢复。
    # ---- board_columns：开始时间 / 周数（T-267i141 用户要求）----
    _bcols = [r[1] for r in conn.execute('PRAGMA table_info(board_columns)').fetchall()]
    if 'begin_date' not in _bcols:
        conn.execute("ALTER TABLE board_columns ADD COLUMN begin_date TEXT NOT NULL DEFAULT ''")
    if 'week_no' not in _bcols:
        conn.execute("ALTER TABLE board_columns ADD COLUMN week_no TEXT NOT NULL DEFAULT ''")

    _ncols = [r[1] for r in conn.execute('PRAGMA table_info(org_nodes)').fetchall()]
    if 'deleted' not in _ncols:
        conn.execute('ALTER TABLE org_nodes ADD COLUMN deleted INTEGER NOT NULL DEFAULT 0')
    if 'deleted_at' not in _ncols:
        conn.execute('ALTER TABLE org_nodes ADD COLUMN deleted_at TEXT')
    # 事项层已有 owner / cc 两列（历史语义：存**姓名**），权限判定走 cc。
    # ⚠️ cards.owner 与 boards.owner 的存储口径不同（姓名 vs 账号），
    #    详见 docs/调试指南.md §五点二十四 —— 权限内核按「账号或姓名」双口径匹配。
    # 归属年份默认值 = 板块创建年份：老数据回填（幂等，只补空值）
    conn.execute("UPDATE board_columns SET year=substr(created_at,1,4)"
                 " WHERE (year IS NULL OR year='') AND created_at IS NOT NULL AND created_at<>''")
    # ---- 归属年份下沉到【板块】层（2026-10-30）----
    # 看板（board_config）不再有自己的年份 —— 年份由每个板块单独绑定。
    # 迁移两步（幂等）：
    #   ① 先把看板的旧年份补进该看板下**没有年份**的板块（只补空值）
    #   ② 再删掉 board_config.year 列
    # ⚠️ 索引 idx_board_config 建在 year 上 → 必须先删索引，否则 DROP COLUMN 会被拒绝。
    bcfg_cols = [r[1] for r in conn.execute('PRAGMA table_info(board_config)').fetchall()]
    if 'year' in bcfg_cols:
        conn.execute("""UPDATE board_columns SET year = (
                           SELECT bc.year FROM board_config bc
                           WHERE bc.board_id = board_columns.board_id)
                         WHERE (year IS NULL OR year='')
                           AND EXISTS (SELECT 1 FROM board_config bc
                                       WHERE bc.board_id = board_columns.board_id AND bc.year<>'')""")
        conn.execute('DROP INDEX IF EXISTS idx_board_config')
        conn.execute('ALTER TABLE board_config DROP COLUMN year')
        conn.execute('CREATE INDEX IF NOT EXISTS idx_board_config ON board_config(dept, attr)')
    # 索引放在 ALTER 之后建（老库要先补列才能建索引）
    conn.execute('CREATE INDEX IF NOT EXISTS idx_subtasks_parent ON card_subtasks(parent_id)')
    cols = [r[1] for r in conn.execute('PRAGMA table_info(team_members)').fetchall()]
    if 'workgroups' not in cols:
        conn.execute("ALTER TABLE team_members ADD COLUMN workgroups TEXT NOT NULL DEFAULT ''")
    if 'account' not in cols:
        conn.execute("ALTER TABLE team_members ADD COLUMN account TEXT NOT NULL DEFAULT ''")
    # 评论 @ 提及：老库补列（mentions 与 owner 字段同口径，分号分隔成员名）
    ccols = [r[1] for r in conn.execute('PRAGMA table_info(comments)').fetchall()]
    if 'mentions' not in ccols:
        conn.execute("ALTER TABLE comments ADD COLUMN mentions TEXT NOT NULL DEFAULT ''")
    # 消息中心：老库补表（SCHEMA 里的 CREATE TABLE IF NOT EXISTS 已覆盖新库，这里只兜底）
    conn.execute('''CREATE TABLE IF NOT EXISTS messages (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        receiver    TEXT NOT NULL,
        sender      TEXT NOT NULL DEFAULT '',
        card_id     TEXT NOT NULL DEFAULT '',
        kind        TEXT NOT NULL DEFAULT 'mention',
        content     TEXT NOT NULL DEFAULT '',
        read_at     TEXT NOT NULL DEFAULT '',
        created_at  TEXT NOT NULL DEFAULT (datetime('now','localtime'))
    )''')
    conn.execute('CREATE INDEX IF NOT EXISTS idx_messages_receiver ON messages(receiver, read_at, id)')
    conn.execute('CREATE INDEX IF NOT EXISTS idx_messages_card ON messages(card_id)')
    # 部门主页相关表（老库兜底）
    conn.execute('''CREATE TABLE IF NOT EXISTS dept_profile (
        dept TEXT PRIMARY KEY, slogan TEXT NOT NULL DEFAULT '',
        intro TEXT NOT NULL DEFAULT '', photo TEXT NOT NULL DEFAULT '',
        updated_at TEXT NOT NULL DEFAULT (datetime('now','localtime')))''')
    conn.execute('''CREATE TABLE IF NOT EXISTS dept_honors (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        dept TEXT NOT NULL, kind TEXT NOT NULL DEFAULT 'dept',
        target_name TEXT NOT NULL DEFAULT '', photo TEXT NOT NULL DEFAULT '',
        remark TEXT NOT NULL DEFAULT '', sort INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL DEFAULT (datetime('now','localtime')))''')
    conn.execute('CREATE INDEX IF NOT EXISTS idx_dept_honors ON dept_honors(dept, kind, sort)')
    conn.execute('''CREATE TABLE IF NOT EXISTS dept_posts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        dept TEXT NOT NULL, title TEXT NOT NULL DEFAULT '',
        content TEXT NOT NULL DEFAULT '', images TEXT NOT NULL DEFAULT '',
        author TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL DEFAULT (datetime('now','localtime')))''')
    conn.execute('CREATE INDEX IF NOT EXISTS idx_dept_posts ON dept_posts(dept, id)')
    # 公告栏（老库兜底）
    conn.execute('''CREATE TABLE IF NOT EXISTS notices (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scope TEXT NOT NULL DEFAULT 'all', title TEXT NOT NULL DEFAULT '',
        content TEXT NOT NULL DEFAULT '', author TEXT NOT NULL DEFAULT '',
        enabled INTEGER NOT NULL DEFAULT 1, sort INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL DEFAULT (datetime('now','localtime')))''')
    conn.execute('CREATE INDEX IF NOT EXISTS idx_notices ON notices(scope, enabled, sort)')
    # workgroups 表兼容（防御旧库缺列）
    wcols = [r[1] for r in conn.execute('PRAGMA table_info(workgroups)').fetchall()]
    for c, ddl in (('parent_id', "ALTER TABLE workgroups ADD COLUMN parent_id INTEGER NOT NULL DEFAULT 0"),
                   ('boards', "ALTER TABLE workgroups ADD COLUMN boards TEXT NOT NULL DEFAULT ''"),
                   ('leader', "ALTER TABLE workgroups ADD COLUMN leader TEXT NOT NULL DEFAULT ''"),
                   ('function', "ALTER TABLE workgroups ADD COLUMN function TEXT NOT NULL DEFAULT ''")):
        if c not in wcols:
            conn.execute(ddl)
    # 「职能说明」（description）已从架构管理模块整体下线：清掉存量库里的遗留列
    _drop_description_columns(conn)
    # 首次导入：cards 为空才导入
    cnt = conn.execute("SELECT COUNT(*) FROM cards WHERE deleted=0").fetchone()[0]
    if cnt == 0 or force_import:
        import_csv(conn)
    # 板块元信息回填：从已有卡片派生板块，创建日期取该板块最早的事项创建时间
    # （必须放在 CSV 导入之后 —— 新库导入完成才有板块可派生）
    conn.execute("""
        INSERT OR IGNORE INTO board_columns
            (col_key, column_id, board_id, column_name, created_at, creator, nature, pinned)
        SELECT cd.board_id || '::' || cd.column_name,
               COALESCE(MIN(NULLIF(cd.column_id,'')), ''),
               cd.board_id,
               cd.column_name,
               MIN(NULLIF(cd.created,'')),
               COALESCE(MIN(NULLIF(cd.creator,'')), ''),
               '日常',
               0
        FROM cards cd
        WHERE cd.deleted=0 AND cd.column_name IS NOT NULL AND cd.column_name!=''
          -- T-267i143：已存在同名板块就不要再插（旧逻辑只靠 col_key 唯一约束，
          -- 板块改名后 col_key=旧名、name=新名 → 约束不触发 → 每次启动插一行重复板块）
          AND NOT EXISTS (SELECT 1 FROM board_columns bc
                          WHERE bc.board_id=cd.board_id AND bc.column_name=cd.column_name)
        GROUP BY cd.board_id, cd.column_name
    """)
    # 架构管理（工作组树）：初始化部门层级（最顶层：财务中心）
    gcnt = conn.execute('SELECT COUNT(*) FROM workgroups').fetchone()[0]
    depts = ['管理部', '总账部', '核算部', '资金部', '商务部']
    def _ensure_center():
        """确保存在最顶层「财务中心」，返回其 id"""
        c = conn.execute('SELECT id FROM workgroups WHERE name=? AND parent_id=0', ('财务中心',)).fetchone()
        if c:
            return c[0]
        conn.execute('INSERT INTO workgroups (name, parent_id) VALUES (?,0)', ('财务中心',))
        return conn.execute('SELECT id FROM workgroups WHERE name=? AND parent_id=0', ('财务中心',)).fetchone()[0]
    if gcnt == 0:
        # 全新库：财务中心 → 部门 → 核算部子组
        cid = _ensure_center()
        for d in depts:
            conn.execute('INSERT INTO workgroups (name, parent_id) VALUES (?,?)', (d, cid))
        hs_id = conn.execute('SELECT id FROM workgroups WHERE name=? AND parent_id=?', ('核算部', cid)).fetchone()[0]
        for sub in ('收入组', '成本组', '费用组', '资产组', '税务组', '统筹'):
            conn.execute('INSERT INTO workgroups (name, parent_id) VALUES (?,?)', (sub, hs_id))
    else:
        # 旧库迁移：确保财务中心存在；将顶层部门挂到财务中心之下
        cid = _ensure_center()
        for d in depts:
            r = conn.execute('SELECT id FROM workgroups WHERE name=? AND parent_id=?', (d, cid)).fetchone()
            if not r:
                r2 = conn.execute('SELECT id FROM workgroups WHERE name=? AND parent_id=0', (d,)).fetchone()
                if r2:
                    conn.execute('UPDATE workgroups SET parent_id=? WHERE id=?', (cid, r2[0]))
                else:
                    conn.execute('INSERT INTO workgroups (name, parent_id) VALUES (?,?)', (d, cid))
        # 财务中心下应只有部门；将其他顶层节点（如转岗）也挂到财务中心下
        for r in conn.execute('SELECT id, name FROM workgroups WHERE parent_id=0 AND name!=?', ('财务中心',)):
            conn.execute('UPDATE workgroups SET parent_id=? WHERE id=?', (cid, r[0]))
        hs_id = conn.execute('SELECT id FROM workgroups WHERE name=? AND parent_id=?', ('核算部', cid)).fetchone()[0]
        grp_names = ('收入组', '成本组', '费用组', '资产组', '税务组', '统筹')
        for sub in grp_names:
            r = conn.execute('SELECT id FROM workgroups WHERE name=? AND parent_id=?', (sub, cid)).fetchone()
            if not r:
                r2 = conn.execute('SELECT id FROM workgroups WHERE name=? AND parent_id=?', (sub, hs_id)).fetchone()
                if not r2:
                    r3 = conn.execute('SELECT id FROM workgroups WHERE name=? AND parent_id=0', (sub,)).fetchone()
                    if r3:
                        conn.execute('UPDATE workgroups SET parent_id=? WHERE id=?', (hs_id, r3[0]))
    # ============================================================
    # 组织架构（新模型）迁移：workgroups → org_nodes / org_roles / org_appointments
    #
    # 幂等：以「org_nodes 是否已有锚点节点」为开关，只在首次迁移时转换存量数据，
    # 之后新建的节点直接写 org_nodes（并同步 workgroups 兼容视图）。
    # ============================================================
    _migrate_org(conn)
    # 看板归属部门 → 架构部门节点（按名称匹配中心/部门节点；匹配不到则保持 0=未配置）
    conn.execute("""UPDATE board_config SET dept_node_id = COALESCE((
                            SELECT n.id FROM org_nodes n
                            WHERE n.name = board_config.dept AND n.node_type IN ('center','dept')
                            ORDER BY n.id LIMIT 1), 0)
                     WHERE dept_node_id = 0 AND dept <> ''""")
    # 看板表：从现有 cards 派生已存在的看板，保证历史看板不丢失（全新看板由 /api/boards 写入）
    for r in conn.execute('SELECT DISTINCT board_id, board_name, workspace_id FROM cards WHERE deleted=0'):
        conn.execute('INSERT OR IGNORE INTO boards (board_id, board_name, workspace_id) VALUES (?,?,?)',
                     (r[0], r[1], r[2] or ''))
    conn.commit()
    conn.close()
    return DB_FILE

def import_csv(conn):
    if not os.path.exists(CSV_FILE):
        print(f'WARN: CSV 不存在 {CSV_FILE}，跳过导入')
        return 0
    cols = ['card_id','board_id','board_name','column_id','column_name','workspace_id',
            'card_name','status','status_name','priority','creator','owner','cc','follower',
            'begin','due','completed','created','modified','description','attachment_count',
            'label','b_sort','entity_type','cover_setted','cover_info','is_filed','created_from',
            'date_status','due_time_ux','begin_date_status','begin_time_ux','comments',
            'column_sort','board_status','board_creator']
    n = 0
    members = set()
    with open(CSV_FILE, encoding='utf-8-sig') as f:
        for r in csv.DictReader(f):
            vals = []
            for c in cols:
                v = r.get(c) or ''
                if c in ('card_id', 'board_id', 'column_id', 'workspace_id') and v.startswith("'"):
                    v = v[1:]  # 去单引号前缀
                vals.append(v)
            conn.execute(
                f"INSERT OR REPLACE INTO cards ({','.join(cols)}) VALUES ({','.join(['?']*len(cols))})",
                vals)
            # 提取成员（owner/cc/follower/creator 去重）
            for c in ('owner', 'cc', 'follower', 'creator'):
                for name in (r.get(c) or '').replace(';', ';').split(';'):
                    name = name.strip()
                    if name and name not in members:
                        members.add(name)
            n += 1
    # 成员入库（幂等）
    for name in sorted(members):
        if name == 'admin':
            continue  # 系统账号不加入成员名单
        conn.execute('INSERT OR IGNORE INTO team_members (name) VALUES (?)', (name,))
    print(f'imported {n} cards from CSV, members={len(members)}')
    return n

if __name__ == '__main__':
    init_db(force_import='--force' in os.sys.argv)
    print('DB ready:', DB_FILE)
