# -*- coding: utf-8 -*-
"""
TAPD 看板 Web 应用 v2 - 多人协作编辑版
- SQLite 存储（cards/users/actions/comments）
- 三层权限：viewer 只读 / editor 可编辑 / admin 全权限
- 卡片级编辑锁：WebSocket 实时广播，5 分钟超时自动释放 + 心跳续期
- 乐观锁：version 字段防并发覆盖
- 操作日志 + 卡片评论
依赖：fastapi, uvicorn（JWT/密码哈希均用标准库）
"""
import json, os, time, hmac, hashlib, base64, secrets, sqlite3, threading, re, asyncio
from collections import defaultdict
from datetime import datetime, date as _date
from typing import Optional, List, Union
from fastapi import FastAPI, HTTPException, Depends, Header, WebSocket, WebSocketDisconnect, Request, Cookie
from fastapi.responses import FileResponse, Response, JSONResponse
from pydantic import BaseModel

# 分级权限内核（2026-11-02）：架构 > 看板 > 板块 > 事项
# 角色继承：架构负责人 ⊃ 看板负责人 ⊃ 板块负责人 ⊃ 事项负责人 ⊃ 参与人
try:
    from .perm import (PermError, E_DENIED, E_CROSS_SCOPE, E_NOT_OWNER, E_NOT_MEMBER,
                       E_LEVEL, E_ADMIN_ONLY, E_SELF_LOCK,
                       LV_NONE, LV_PARTICIPANT, LV_CARD_OWNER, LV_COLUMN_OWNER,
                       LV_BOARD_OWNER, LV_ARCH_OWNER, LV_ADMIN, LV_SUPER,
                       ROLE_NAMES, LEVEL_KEY,
                       OP_VIEW, OP_CREATE, OP_UPDATE, OP_DELETE,
                       OP_ASSIGN_OWNER, OP_ASSIGN_PARTICIPANT, OP_EDIT_CONTENT,
                       ALL_OPS, OP_MIN_LEVEL, OP_TARGET_LEVEL,
                       resource_chain, effective_level, has_role, can_do, can_do_level,
                       require_perm,
                       require_perm_level, can_do_level,
                       assert_same_arch, identity_names, _split_list,
                       _arch_scope_nodes, _arch_leader_nodes)
    PERM_ENABLED = True
except ImportError:                      # pragma: no cover —— 直接以脚本方式运行时
    PERM_ENABLED = False
    print('[WARN] perm.py 未加载 —— 分级权限校验不可用')

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_FILE = os.path.join(BASE_DIR, '..', 'app.db')
STATIC_DIR = os.path.join(BASE_DIR, '..', 'static')
SECRET = os.environ.get('APP_SECRET', 'tapd-webapp-dev-secret-change-me')
TOKEN_TTL = 7 * 24 * 3600
LOCK_TIMEOUT = 300
LOCK_TAKEOVER_IDLE = 90   # T-267i244-quater：心跳停止超过该秒数视为僵尸锁，允许接管（前端 30s 心跳）
LOCK_HEARTBEAT = 60
WS_IDLE_TIMEOUT = 70   # WS 空闲判定（#113）：前端 25s 心跳，2.8 倍容差

# ---------------- 登录失败锁定策略 ----------------
# 连续失败 LOGIN_FAIL_THRESHOLD 次 → 冷却 LOGIN_COOLDOWN 秒内不允许再试
# 连续失败 LOGIN_LOCK_THRESHOLD 次 → 永久锁定，需管理员重置
LOGIN_FAIL_THRESHOLD = 5
LOGIN_COOLDOWN = 180          # 3 分钟
LOGIN_LOCK_THRESHOLD = 10
SUPER_ADMIN = 'admin'   # 内置超级管理员（不可删/改密码/改角色/换绑）

# T-267i91：文本字段字数限制（超管统一配置，存库全局生效）
try:
    from .text_limits import (TEXT_FIELD_DEFS, TEXT_LIMIT_CEILING, text_limit_defaults,
                              text_limit_stored_map, text_limit_of, text_check,
                              text_check_field, text_field_meta, _set_dbq as _tl_set_dbq)
except ImportError:                      # pragma: no cover —— 直接以脚本方式运行时
    try:
        from text_limits import (TEXT_FIELD_DEFS, TEXT_LIMIT_CEILING, text_limit_defaults,
                                 text_limit_stored_map, text_limit_of, text_check,
                                 text_check_field, text_field_meta, _set_dbq as _tl_set_dbq)
    except ImportError:
        TEXT_FIELD_DEFS, TEXT_LIMIT_CEILING = {}, 200000
        text_limit_defaults = text_limit_stored_map = text_limit_of = lambda *a, **k: None
        text_field_meta = lambda *a, **k: {}
        text_check_field = lambda *a, **k: (a[1] if len(a) > 1 else '')
        _tl_set_dbq = None
        def text_check(*a, **k):
            return a[1] if len(a) > 1 else ''

# T-194 建库期遗留测试账号（2026-08-18 与 admin 同批创建的空密码测试号：
# 从未登录、无成员绑定、业务表零引用；docs/archive/TAPD工作台迁移方案.md 有记载）。
# 人员清单中仅超级管理员可见（本地库已于 2026-11-12 清除，此过滤保护
# 尚存这些账号的开发/生产服务器，防止同步/恢复后再次出现在管理界面）。
LEGACY_TEST_ACCOUNTS = ('zhangsan', 'lisi', 'testerB', 'accB', 'accC')
# 「无负责人」筛选的哨兵值：前端下拉用它表示「负责人为空」。
# 不能用空字符串（那是「全部负责人」），也不能与真实负责人重名（负责人是中文姓名）。
OWNER_NONE = '__no_owner__'


def _norm_date(s):
    """归一化日期筛选参数 → 'YYYY-MM-DD'；空值或非法格式返回 None（该条件不参与筛选）。

    接受 'YYYY-MM-DD' / 'YYYY-MM-DD HH:MM' / 'YYYY-MM-DD HH:MM:SS' / 'YYYY/MM/DD'。
    非法值一律忽略而不报错 —— 避免一个脏参数让整个列表接口 500。
    """
    if s is None:
        return None
    s = str(s).strip()
    if not s:
        return None
    for f in ('%Y-%m-%d', '%Y-%m-%d %H:%M:%S', '%Y-%m-%d %H:%M', '%Y/%m/%d'):
        try:
            return datetime.strptime(s, f).strftime('%Y-%m-%d')
        except ValueError:
            pass
    return None
def week_label(s) -> str:
    """周数标签：按**自然周（周一 ~ 周日）**计算，格式「2026年第41周」。

    归属年采用 ISO-8601 规则 —— 该周**周四**所在的年份（与 Excel / ISO 周编号一致），
    所以跨年周的归属年可能与日历年不同（如 2027-01-01 属于 2026 年第 53 周）。
    空值 / 非法日期返回空串。
    """
    m = re.match(r'^(\d{4})-(\d{1,2})-(\d{1,2})', str(s or '').strip())
    if not m:
        return ''
    try:
        d = _date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
    except ValueError:
        return ''
    iso = d.isocalendar()
    return '%d年第%d周' % (iso[0], iso[1])


WEEK_RE = re.compile(r'^\d{4}年第(\d{1,2})周$')


def week_sort_key(v):
    """周数排序键：把「2026年第41周」折成 (2026, 41) 这样的组合整数。

    ⚠️ 不能直接按字符串排序 —— 字典序下「第3周」会排在「第31周」**后面**
    （比较到 '3' 与 '周' 时 '3' 更大），列表会变成
    「第31周、第33周、第3周、第44周、第4周」这种乱序。
    这里用 (年, 周号) 数值对排序 → 等价于 202601 ~ 202644 的整数序。
    非标准标签统一排到最后并保持彼此的原始次序（稳定排序）。
    """
    s = (v or '').strip()
    m = re.match(r'^(\d{4})年第(\d{1,2})周$', s)
    if m:
        return (int(m.group(1)), int(m.group(2)), 0, s)
    return (9999, 0, 1, s)


def _norm_week(v) -> str:
    """周数字段归一：接受「2026年第41周」或「2026-41」，返回标准标签；非法值报错。"""
    s = str(v or '').strip()
    if not s:
        return ''
    m = WEEK_RE.match(s)
    if m:
        wk = int(m.group(1))
        if 1 <= wk <= 53:
            return s
        raise HTTPException(400, '周数应在第 1 ~ 53 周之间')
    m = re.match(r'^(\d{4})-(\d{1,2})$', s)
    if m:
        wk = int(m.group(2))
        if 1 <= wk <= 53:
            return '%s年第%d周' % (m.group(1), wk)
    raise HTTPException(400, '周数格式应为「2026年第41周」')


def _norm_weeks(v) -> str:
    """周数**多值**归一（#205p）：接受「;」「；」「、」「，」分隔的多个周数
    （每项支持「2026年第41周」/「2026-41」），逐项归一 → 去重 → 按时间升序，
    以「;」连接存储。空值返回空串；单项非法报 400（与 _norm_week 同口径）。"""
    parts = [x for x in re.split(r'[;；、，]', str(v or '')) if x.strip()]
    if not parts:
        return ''
    out, seen = [], set()
    for x in parts:
        w = _norm_week(x)
        if w not in seen:
            seen.add(w)
            out.append(w)
    out.sort(key=week_sort_key)
    return ';'.join(out)


CARD_FIELDS = ['card_id','board_id','board_name','column_id','column_name','workspace_id',
    'card_name','status','status_name','priority','creator','owner','cc','follower',
    'begin','due','completed','created','modified','description','attachment_count',
    'label','b_sort','entity_type','cover_setted','cover_info','is_filed','created_from',
    'date_status','due_time_ux','begin_date_status','begin_time_ux','comments',
    'column_sort','board_status','board_creator','parent_id','pinned',
    'week_no','copy_from']

app = FastAPI(title="财务综合事务平台 FISP", docs_url=None, redoc_url=None)


# ---------------- 分级权限：异常处理与辅助（2026-11-02）----------------
if PERM_ENABLED:
    @app.exception_handler(PermError)
    async def _perm_error_handler(request: Request, exc: PermError):
        # 统一越权返回形式：**HTTP 403 + 固定错误体**。
        # 错误体结构（前端与外部调用方据此判断）：
        # {error: PERMISSION_DENIED, code: <细分错误码>, message: <可读提示>,
        #  need_level: 4, need_role: 看板负责人, have_level: 1, have_role: 参与人,
        #  resource: board:xxx, op: delete}
        return JSONResponse(status_code=403, content=exc.to_dict())


def perm_chain(board_id=None, column_id=None, card_id=None):
    # 定位资源链（架构 → 看板 → 板块 → 事项）
    return resource_chain(dbq, board_id=board_id, column_id=column_id, card_id=card_id)


def perm_check(username, chain, op, resource_level, resource_desc='', min_level=None):
    # 分级权限校验 —— 不通过直接抛 PermError（→ 403）。
    #
    # ⚠️ **两个维度必须分开**（本项目踩过坑）：
    #   · resource_level = **目标资源在哪一层**（架构/看板/板块/事项）
    #   · min_level      = **执行该操作所需的最低角色等级**
    #   之前把两者混用一个参数 → 「架构负责人改事项」被误判成 level_mismatch。
    #
    # min_level 省略时用 perm.py 的默认门槛（OP_MIN_LEVEL）。
    # 管理员（role=admin）与超管（username=admin）超脱本体系，拥有全部权限；
    # 但「配置管理员权限」只允许超管。
    if not PERM_ENABLED:
        return
    if min_level is None:
        require_perm(dbq, username, chain, op, resource_level,
                     resource_desc=resource_desc,
                     is_admin=is_admin(username), is_super=(username == SUPER_ADMIN))
    else:
        require_perm_level(dbq, username, chain, op, resource_level, min_level,
                           resource_desc=resource_desc,
                           is_admin=is_admin(username), is_super=(username == SUPER_ADMIN))


def perm_check_pass(username, chain, op, resource_level, min_level=None):
    # 「能不能做」的**布尔版**判定 —— 不抛异常，用于给前端渲染能力标记。
    # 与 perm_check() 共用同一套判定逻辑（perm.py 的 can_do），
    # 保证「前端显示能做」与「后端真放行」永不打架。
    if not PERM_ENABLED:
        return True
    if username == SUPER_ADMIN:
        return True
    if is_admin(username):
        return True
    if min_level is None:
        ok, _info = can_do(dbq, username, chain, op, resource_level,
                           is_admin=False, is_super=False)
    else:
        ok, _info = can_do_level(dbq, username, chain, op, resource_level, min_level,
                                 is_admin=False, is_super=False)
    return bool(ok)


def perm_check_arch_scope(username, op, resource_desc='', node_id=None,
                          action_desc='在该架构下新增看板'):
    # 「在所属架构下新增看板」这类**没有具体目标资源**的操作。
    # 判定：操作者是否是**任一架构节点**的负责人（架构负责人及以上）。
    # ⚠️ 边界：若操作者不是任何架构的负责人 → 拒绝（fail-closed）。
    #   管理员/超管超脱本体系，直接放行。
    #   action_desc：报错文案里的动作描述（#205ad 封存/启用看板复用本判定）。
    if not PERM_ENABLED:
        return
    if username == SUPER_ADMIN or is_admin(username):
        return
    scope = _arch_scope_nodes(dbq, username)
    if not scope:
        raise PermError(E_NOT_OWNER,
                        '只有架构负责人才能' + action_desc,
                        need_level=LV_ARCH_OWNER, have_level=LV_NONE,
                        resource=resource_desc, op=op)
    if node_id and node_id not in scope:
        raise PermError(E_CROSS_SCOPE,
                        '无权在该架构下执行此操作（不在你的负责范围内）',
                        need_level=LV_ARCH_OWNER, have_level=LV_ARCH_OWNER,
                        resource=resource_desc, op=op)


def perm_level_of(username, chain):
    # 取操作者对某资源的有效角色等级（供前端展示「你在这里是什么身份」）
    if not PERM_ENABLED:
        return LV_NONE
    if username == SUPER_ADMIN:
        return LV_SUPER
    if is_admin(username):
        return LV_ADMIN
    return effective_level(dbq, username, chain)

# ---------------- 数据库 ----------------
_WAL_READY = False
_local = threading.local()

def get_conn():
    """**每线程复用**一个 SQLite 连接。

    为什么复用（实测数据，Windows 本地）：
      · 新建连接并执行**第一条**语句要 ~1.15ms（文件锁开销），之后的语句几乎免费；
      · 一次权限判定要查 20 多个小表 → 旧写法（每次查询开+关一个连接）
        白花 20~30ms，列表接口整体变慢；
      · 改成每线程一个连接后，连接开销只付一次，DB 相关操作快约 10 倍。

    线程安全：FastAPI 的同步接口跑在线程池里，每个线程各持一份连接，
    互不共享（`check_same_thread=False` 只是兜底）。
    """
    conn = getattr(_local, 'conn', None)
    if conn is not None:
        return conn
    conn = sqlite3.connect(DB_FILE, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    # #165：并发写（保存全部/部门参与人同步）在 WAL 下仍可能撞写锁 ——
    #   busy_timeout 让本连接等待锁释放（5s）而不是立刻 OperationalError: database is locked
    conn.execute('PRAGMA busy_timeout=5000')
    if not _WAL_READY:
        # WAL 是**数据库文件级**设置（写进文件头），设置一次即持久生效，
        # 不需要每次连接都执行。
        try:
            conn.execute('PRAGMA journal_mode=WAL')
            globals()['_WAL_READY'] = True
        except sqlite3.Error:
            pass
    _local.conn = conn
    return conn

def dbq(sql, params=()):
    conn = get_conn()
    try:
        return conn.execute(sql, params).fetchall()
    except Exception:
        # 连接是复用的：出错时必须回滚，避免把未提交事务留给后续请求
        try:
            conn.rollback()
        except Exception:
            pass
        raise

def dbe(sql, params=()):
    conn = get_conn()
    try:
        cur = conn.execute(sql, params)
        conn.commit()
        return cur
    except Exception:
        try:
            conn.rollback()
        except Exception:
            pass
        raise

# T-267i91：把 dbq 注入 text_limits 模块（配置读取依赖它）。
# 必须放在 dbq 定义之后 —— text_limits 是独立模块，用惰性注入避免循环导入。
try:
    _tl_set_dbq(dbq)
except Exception as e:                    # pragma: no cover
    print('WARN: text_limits dbq 注入失败:', e)

# ---------------- 密码 / JWT（标准库） ----------------
def hash_pw(pw: str) -> str:
    salt = secrets.token_hex(8)
    dk = hashlib.pbkdf2_hmac('sha256', pw.encode(), salt.encode(), 100000)
    return f'pbkdf2${salt}${dk.hex()}'

def verify_pw(pw: str, stored: str) -> bool:
    try:
        _, salt, hexd = stored.split('$')
        dk = hashlib.pbkdf2_hmac('sha256', pw.encode(), salt.encode(), 100000)
        return hmac.compare_digest(dk.hex(), hexd)
    except Exception:
        return False

def b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b'=').decode()

def b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + '=' * (-len(s) % 4))

def make_token(username: str, seq: int = None) -> str:
    # seq = 会话代数（#110 单点登录）：与 users.active_seq 绑定，
    # 每次登录 seq+1 → 该用户此前签发的所有 token（含 7 天 TTL 内的）立即失效。
    # 不传 seq 时自动取当前活跃代数（供运维/测试脚本造有效 token）；
    # 生产签发只有 login 一处，永远显式传 seq。
    if seq is None:
        row = dbq('SELECT active_seq FROM users WHERE username=?', (username,))
        seq = int(row[0]['active_seq'] or 0) if row else 0
    payload = {'u': username, 's': int(seq), 'exp': int(time.time()) + TOKEN_TTL}
    body = b64e(json.dumps(payload).encode())
    sig = b64e(hmac.new(SECRET.encode(), body.encode(), hashlib.sha256).digest())
    return body + '.' + sig

def verify_token(token: str) -> Optional[str]:
    try:
        body, sig = token.split('.')
        expect = b64e(hmac.new(SECRET.encode(), body.encode(), hashlib.sha256).digest())
        if not hmac.compare_digest(sig, expect):
            return None
        payload = json.loads(b64d(body))
        if payload.get('exp', 0) < time.time():
            return None
        u = payload.get('u')
        # 单点登录（#110）：token 携带的会话代数必须与 users.active_seq 一致。
        # 旧格式 token（无 s 字段）视为无效——升级后全员重新登录一次，一次性成本。
        row = dbq('SELECT active_seq FROM users WHERE username=?', (u,))
        if not row:
            return None
        if int(payload.get('s', -1)) != int(row[0]['active_seq'] or 0):
            return None
        return u
    except Exception:
        return None

# ---------------- 权限 ----------------
def get_user(username: str):
    rows = dbq('SELECT * FROM users WHERE username=?', (username,))
    return dict(rows[0]) if rows else None

def user_role(username: str) -> str:
    u = get_user(username)
    return u['role'] if u else ''

def _member_display_name(username: str) -> str:
    """账号对应的成员姓名（顶栏显示「姓名(账号)」用）。
    账号未绑定成员、或绑定的姓名与账号相同（本身就是姓名）时返回空串，
    由前端回退为「只显示账号」。"""
    row = dbq('SELECT name FROM team_members WHERE account=? LIMIT 1', (username,))
    if not row:
        return ''
    name = (row[0]['name'] or '').strip()
    if not name or name == username:
        return ''
    return name

_LEADER_ALL = '__ALL_BOARDS__'   # 负责人范围含'*'（全量）的标记

def _all_board_ids() -> set:
    """全部看板 id 集合（boards 表 ∪ cards 派生）。"""
    return {b['board_id'] for b in _all_boards()}


def _node_bound_boards(node: dict, owned=None, wg_by_id=None) -> set:
    """单个架构节点「绑定」的看板集合（按节点类型派生，与看板管理口径一致）。

    · 中心(center) = 全部看板（管理层全范围）
    · 部门(dept)   = 归属该部门的看板（board_config.dept_node_id 派生，唯一真相）
    · 小组(group)  = 工作组手工勾选的看板（workgroups.boards）

    【修复】此前部门/中心节点一律去读 workgroups.boards，而该字段对
    部门/中心恒为空 → 负责范围层算出来永远是空集，负责人权限范围形同虚设。
    这里改为按节点类型派生，与「看板管理 · 归属部门」保持同一真相。
    """
    ntype = node.get('node_type')
    # T-267i155：封存看板不参与任何「节点绑定」口径（显示 / 候选池 / 权限范围）
    _arch = _archived_board_ids()
    if ntype == 'center':
        return _all_board_ids() - _arch
    if ntype == 'dept':
        owned = owned if owned is not None else _dept_owned_boards()
        return set(owned.get(node['id'], set())) - _arch
    # 小组节点：读工作组的工绑定
    if wg_by_id is None:
        wg_by_id = {r['id']: dict(r) for r in dbq('SELECT id, boards FROM workgroups')}
    wg = wg_by_id.get(node.get('wg_id') or 0)
    raw = (wg['boards'] or '').strip() if wg else ''
    if raw == '*':
        return _all_board_ids() - _arch
    return ({x for x in raw.split(',') if x} - _arch) if raw else set()


def _node_arch_boards(node: dict, owned=None, wg_by_id=None, nmap=None) -> set:
    """节点「**架构下所有看板**」（2026-11-03）。

    = ① 本节点归属的看板（dept/center 口径：board_config.dept_node_id）
    + ② 本节点**及其全部后代**小组节点**已手工绑定**的看板（workgroups.boards）

    ⚠️ 为什么需要它（用户反馈的根因）：
      【架构管理】的「板块绑定」勾选池原来取 `parentBoardLimit(父节点)`
      = 父部门的**归属**看板 → 部门下的小组永远显示「未绑定板块」且勾不到任何东西
      （子组被父部门的归属范围卡死）。部门长/组长需要的恰恰是
      「本部门架构下所有看板」，才能给子组绑定。

    ⚠️ 不改变可见性口径 —— 只用于【架构管理】的绑定勾选池。
    """
    if not node:
        return set()
    if owned is None:
        owned = _dept_owned_boards()
    if wg_by_id is None:
        wg_by_id = {r['id']: dict(r) for r in dbq('SELECT id, boards FROM workgroups')}
    out = set()
    nid = node['id']
    # ① 本节点归属的看板
    out |= set(owned.get(nid, set()))
    # ② 本节点及其全部后代小组已绑定的看板
    if nmap is None:
        nmap = _org_node_map()
    for sub in [nid] + list(_org_node_descendants(nid, list(nmap.values()))):
        sub_node = nmap.get(sub)
        if not sub_node:
            continue
        wg = wg_by_id.get(sub_node.get('wg_id') or 0)
        raw = (wg['boards'] or '').strip() if wg else ''
        if raw == '*':
            out |= _all_board_ids()
        elif raw:
            out |= {x for x in raw.split(',') if x}
    # T-267i155：封存看板不进「架构下所有看板」（绑定池 / 架构树显示）
    return out - _archived_board_ids()


def _leader_scope_boards(username: str) -> set:
    """负责范围层：负责人额外拥有的看板（其负责节点 **及其全部后代** 绑定的看板）。"""
    nodes = _org_leader_nodes(username)
    if not nodes:
        return set()
    nmap = _org_node_map()
    owned = _dept_owned_boards()
    wg_by_id = {r['id']: dict(r) for r in dbq('SELECT id, boards FROM workgroups')}
    out = set()
    for n in nodes:
        nid = n['id']
        for sub in [nid] + list(_org_node_descendants(nid, list(nmap.values()))):
            node = nmap.get(sub)
            if node:
                out |= _node_bound_boards(node, owned, wg_by_id)
    return out


def _leader_boards(username: str):
    """【兼容保留·诊断用】负责人（部门长/组长）负责范围绑定的看板并集。

    权限判定不再走这里 —— 实际判定走 _leader_scope_boards()（按节点类型派生绑定）。
    保留本函数是为了兼容既有引用/测试，并便于排查「负责人范围」相关问题。

    登录账号 → 关联的成员中文名也要匹配（workgroups.leader 存的是成员名）。
    返回 None=非负责人；_LEADER_ALL=负责人且范围含'*'（全量）；set=负责人受限看板（可为空）。"""
    candidates = [username]
    row = dbq('SELECT name FROM team_members WHERE account=?', (username,))
    if row and row[0]['name'] and row[0]['name'] != username:
        candidates.append(row[0]['name'])
    marks = ','.join('?' * len(candidates))
    rows = dbq(f'SELECT id, parent_id, boards FROM workgroups WHERE leader IN ({marks})', candidates)
    # 【架构管理】优先：若该成员在架构管理里有「负责人」岗位任命（部门长/组长/
    # 中心负责人/总经理），以其负责范围为准 —— 旧 workgroups.leader 字段仅作回退，
    # 避免两套机制并存时负责人范围被旧字段带偏。
    org_rows = _org_leader_nodes(username)
    if org_rows:
        scope = _leader_scope_boards(username)
        if scope >= _all_board_ids() and scope:
            return _LEADER_ALL
        return scope
    if not rows:
        return None
    all_rows = dbq('SELECT id, parent_id, boards FROM workgroups')
    children = defaultdict(list)
    for r in all_rows:
        children[r['parent_id']].append(r)
    merged = set()

    def collect(node):
        nonlocal merged
        b = (node['boards'] or '').strip()
        if b == '*':
            return True
        if b:
            merged |= set(x for x in b.split(',') if x)
        for c in children.get(node['id'], []):
            if collect(c):
                return True
        return False

    for r in rows:
        if collect(r):
            return _LEADER_ALL
    return merged


def _org_leader_nodes(username):
    """该成员担任「架构负责人」的节点列表 —— **两来源并集**（#228 T-020 合并，
    与 perm._arch_leader_nodes 同口径）：

    来源 B：org_appointments 岗位任命（group_leader/dept_head/center_head/gm）；
    来源 A：org_nodes.owner 显式配置（账号与成员姓名双口径，与任命一致的匹配方式）。

    ⚠️ 语义对齐：owner-only 配置者此前在 perm 层是架构负责人（LV_ARCH_OWNER、
    可新建看板），但负责范围看板（_leader_scope_boards）与协作部门授权
    （_collab_dept_boards）只认任命 → 「能过权限检查却看不到负责范围数据」。
    合并后四条消费链路（可见性/协作授权/管理范围/诊断）与 perm 层口径一致。

    返回 [{'id','parent_id','node_type','wg_id'}]；
    节点绑定的看板由 _node_bound_boards() 按节点类型派生（不再直接读 workgroups.boards）。
    """
    candidates = [username]
    row = dbq('SELECT name FROM team_members WHERE account=?', (username,))
    if row and row[0]['name'] and row[0]['name'] != username:
        candidates.append(row[0]['name'])
    all_names = list(dict.fromkeys(list(candidates) + [username]))
    marks = ','.join('?' * len(all_names))
    rows = dbq(f"SELECT DISTINCT n.id, n.parent_id, n.node_type, n.wg_id"
               f" FROM org_appointments a"
               f" JOIN org_nodes n ON n.id = a.node_id"
               f" JOIN team_members m ON m.id = a.member_id"
               f" WHERE a.role_key IN ('group_leader','dept_head','center_head','gm')"
               f" AND (m.account IN ({marks}) OR m.name IN ({marks}) OR m.account=? OR m.name=?)",
                 all_names + all_names + [username, username])
    out = [dict(r) for r in rows]
    seen = {r['id'] for r in out}
    # 来源 A：org_nodes.owner 显式配置（与 perm 同口径；节点可能同时有任命 → 去重）
    for r in dbq(f'SELECT id, parent_id, node_type, wg_id FROM org_nodes'
                 f' WHERE owner IN ({marks})', all_names):
        if r['id'] not in seen:
            out.append(dict(r))
            seen.add(r['id'])
    return out


# ---------------- 归属部门（架构层级）与板块归属 ----------------
# 看板的「归属部门」不再用固定枚举，而是绑定到 org_nodes 的中心/部门节点：
#   中心级部门（如财务中心）= 全部板块，其板块对全员展示；
#   部门级节点 = 该部门拥有的板块，挂靠该部门的成员可见。
# 看板管理（board_config.dept_node_id）是唯一真相，架构管理里的
# 「板块绑定」按此联动展示，避免两处口径不一致。
def _dept_nodes():
    """架构中的部门层级节点（中心 + 部门）。

    排序（2026-11-09 #103）：按 org_nodes.sort（架构管理的上移/下移手工排序），
    同 sort 时按 id —— 目录界面的部门顺序与架构管理界面保持一致。
    """
    rows = dbq("SELECT id, name, node_type, parent_id FROM org_nodes "
               "WHERE node_type IN ('center','dept') AND IFNULL(deleted,0)=0"
               " ORDER BY sort, id")   # T-267i115：软删除的部门不再出现在各类下拉/部门列表
    return [dict(r) for r in rows]


def _dept_options():
    """归属部门下拉选项（供看板管理使用）。"""
    return [{'id': r['id'], 'name': r['name'], 'node_type': r['node_type'],
             'is_center': 1 if r['node_type'] == 'center' else 0} for r in _dept_nodes()]


def _board_dept_pool_accounts(bid: str):
    """看板负责人/参与人的部门约束（2026-11-12）。

    口径（与看板管理前端 bcDeptPoolAccounts 一致）：
      · 归属部门 = 中心级节点（如财务中心）或未配置归属 → None = 不限（全员可选）；
      · 归属部门 = 部门级节点 → 候选 = 该部门成员
        （team_members.departments 含该部门名，#165 部门单一来源口径）。
    返回 None 或允许的账号集合（供 acl / participants 写端点做 400 校验，
    防止绕过前端直调 API 写入不符合部门约束的人员）。
    """
    row = dbq('SELECT dept, dept_node_id FROM board_config WHERE board_id=? '
              'ORDER BY id LIMIT 1', (bid,))
    if not row:
        return None
    dept = (row[0]['dept'] or '').strip()
    if not dept:
        return None
    nid = _dept_node_of_board(dept, row[0]['dept_node_id'])
    n = dbq('SELECT node_type FROM org_nodes WHERE id=?', (nid,)) if nid else []
    node = n[0] if n else None
    if node and node['node_type'] == 'center':
        return None
    accs = set()
    for r in dbq('SELECT account, departments FROM team_members'):
        depts = {x.strip() for x in (r['departments'] or '').split(',') if x.strip()}
        if dept in depts and (r['account'] or '').strip():
            accs.add(r['account'].strip())
    return accs


def _collab_dept_accounts(bid: str):
    """协同部门成员账号集合（T-013d 协作部门；#205q 并入选人池）。

    board_config.collab_depts 存 org_nodes.id（,分隔，仅中心级归属看板可配）
    → 解析节点名 → team_members.departments 含该部门名的账号。
    未配置/节点已删 → 空集。"""
    row = dbq('SELECT collab_depts FROM board_config WHERE board_id=? '
              'ORDER BY id LIMIT 1', (bid,))
    if not row:
        return set()
    ids = set()
    for x in (row[0]['collab_depts'] or '').split(','):
        x = x.strip()
        if x.isdigit():
            ids.add(int(x))
    if not ids:
        return set()
    names = set()
    for nid in ids:
        n = dbq('SELECT name FROM org_nodes WHERE id=?', (nid,))
        if n:
            names.add(n[0]['name'])
    if not names:
        return set()
    accs = set()
    for r in dbq('SELECT account, departments FROM team_members'):
        depts = {x.strip() for x in (r['departments'] or '').split(',') if x.strip()}
        if depts & names and (r['account'] or '').strip():
            accs.add(r['account'].strip())
    return accs


def _collab_dept_names(bid: str):
    """协同部门**名称**列表（#205q：/api/me 下发，前端选人池计算用）。"""
    row = dbq('SELECT collab_depts FROM board_config WHERE board_id=? '
              'ORDER BY id LIMIT 1', (bid,))
    if not row:
        return []
    names = []
    for x in (row[0]['collab_depts'] or '').split(','):
        x = x.strip()
        if not x.isdigit():
            continue
        n = dbq('SELECT name FROM org_nodes WHERE id=?', (int(x),))
        if n and n[0]['name'] not in names:
            names.append(n[0]['name'])
    return names


# ---------------- ACL 指派范围（2026-11-17 用户要求）：写入剔除 + 读取过滤 ----------------
# 层级链与前端选人池同口径（T-132/133/135）：
#   看板层 = 归属部门池（None=不限）；板块层 = 上级看板 owner+participants ∩ 部门池；
#   事项层 = 上级板块 owner+participants（未登记板块回退看板 ACL）∩ 部门池。
# 凡超出允许范围的配置值：**写入时直接剔除**（响应带回 removed 名单，前端 toast 提示），
# **读取时**（/api/me 看板 ACL、/api/cards 板块元信息）同样过滤下发。
def _board_allowed_accounts(bid: str):
    """看板层允许指派账号集合（None = 不限：归属部门未配置或中心级）。
    #205q：协同部门成员并入（板块/事项筛选受制于看板=看板 ACL+协同部门）。"""
    pool = _board_dept_pool_accounts(bid)
    if pool is None:
        return None
    return pool | _collab_dept_accounts(bid)


def _special_board_members(bid: str):
    """T-267i280（用户 2026-12-10「板块的筛选来源于看板，为何要频繁同步」）：
    专项看板的**有效参与人** = 绑定小组的全部组员 − 负责人，**实时计算**，不读存量 participants。
    非专项看板返回 None（调用方沿用存量名单）。
    """
    g = _board_group_node(bid)
    if not g or (g.get('node_type') or '') != 'special':
        return None
    owner = board_owner(bid) or ''
    return {a for a in _board_group_members(g['id']) if a and a != owner}


def _column_allowed_accounts(bid: str, actor: str = None):
    """板块层允许指派账号集合（#205q 口径修订）：= 上级看板 owner+participants
    **∪ 协同部门成员** —— 板块的筛选/选人受制于**看板**，不再与架构部门池做交集
    （用户反馈：板块已配置的参与人被架构范围错误排除、协同部门未并入）。
    看板 ACL 与协同部门均空 → 空集（完全限制，与前端空选人池一致）。"""
    acl = set()
    row = dbq('SELECT owner, participants, collab_accounts FROM boards WHERE board_id=?', (bid,))
    if row:
        _ow = board_owner(bid)             # 实时负责人（组长）
        if _ow:
            acl.add(_ow)
        _sp = _special_board_members(bid)
        if _sp is not None:
            acl |= _sp                     # 专项：参与人 = 全组组员（实时，无需同步）
        else:
            acl |= {x.strip() for x in (row[0]['participants'] or '').split(',') if x.strip()}
        acl |= {x.strip() for x in (row[0]['collab_accounts'] or '').split(',') if x.strip()}   # T-267i238：跨组协同
    acl |= _collab_dept_accounts(bid)
    if is_admin(actor or ''):
        return None          # 管理员指派不受池限（#138 用户认可口径）
    return acl


def _col_acl_all_empty(bid: str, column_id: str = '', column_name: str = '') -> bool:
    """#230（2026-11-27 用户立规）：板块负责人/参与人是否**全空**。
    板块行存在且 owner/participants 均未配置 → True（禁止指派事项人员）；
    板块行不存在（未登记）→ False（沿用看板回退口径，不在本约束拦截）。"""
    col = None
    if (column_id or '').strip():
        col = dbq('SELECT owner, participants FROM board_columns WHERE board_id=? AND column_id=? LIMIT 1',
                  (bid, column_id))
    if col is None and (column_name or '').strip():
        col = dbq('SELECT owner, participants FROM board_columns WHERE board_id=? AND column_name=? LIMIT 1',
                  (bid, column_name.strip()))
    if col is None:
        return False
    return not (col[0]['owner'] or '').strip() and not (col[0]['participants'] or '').strip()


def _card_allowed_accounts(bid: str, column_id: str = '', actor: str = None,
                           column_name: str = ''):
    """事项层允许指派账号集合 = 上级板块 owner+participants
    （板块未登记回退看板 ACL）—— #205q 口径修订：**不再与架构部门池做交集**，
    事项的参与人/负责人范围取决于板块所配置的人员（板块层已受制于看板）。
    column_name 兜底（#140）：column_id 查不到板块行时按板块名查——
    防止「只传板块名不传 column_id」的请求绕过板块池直落看板池。"""
    acl = set()
    col = None
    if (column_id or '').strip():
        col = dbq('SELECT owner, participants FROM board_columns WHERE board_id=? AND column_id=? LIMIT 1',
                  (bid, column_id))
    if col is None and (column_name or '').strip():
        col = dbq('SELECT owner, participants FROM board_columns WHERE board_id=? AND column_name=? LIMIT 1',
                  (bid, column_name.strip()))
    src = col if col else dbq('SELECT owner, participants FROM boards WHERE board_id=?', (bid,))
    if src:
        _ow = board_owner(bid) if col is None else (src[0]['owner'] or '').strip()
        if _ow:
            acl.add(_ow)
        if col is None:
            _sp = _special_board_members(bid)
            if _sp is not None:
                acl |= _sp
            else:
                acl |= {x.strip() for x in (src[0]['participants'] or '').split(',') if x.strip()}
        else:
            acl |= {x.strip() for x in (src[0]['participants'] or '').split(',') if x.strip()}
    # T-267i281（用户 2026-12-10）：事项池也**实时**校验 —— 板块里挂的人若已不在看板池
    #   （组员退出小组 / 组长换人 / 专项名单变化），立刻从可指派名单里剔除，不等同步。
    if col is not None:
        _parent = _column_allowed_accounts(bid, actor)
        if _parent is not None:
            acl &= _parent
    # T-267i245：看板「跨组协同人员」允许担任事项负责人/参与人（与看板参与人同等）
    acl |= set(_board_collab_accounts(bid))
    if is_admin(actor or ''):
        return None          # 管理员指派不受池限
    # T-267i188：本架构部门长特殊放行（否则保存时会被“范围剔除”静默丢掉）
    return acl | _board_dept_head_accounts(bid)


def _board_dept_head_accounts(bid: str) -> set:
    """T-267i188（用户 2026-12-07）：事项负责人/参与人**特殊放行本架构的部门长**。

    口径与前端 cardPickPool 一致：看板归属节点（board_config.dept_node_id，
    失效时按部门名回退）落在部门长的管辖范围（dept_head 节点 + 后代）内 → 放行。
    仅用于事项层池；看板/板块负责人仍禁部门长（B16）。
    """
    cfg = dbq('SELECT dept, dept_node_id FROM board_config WHERE board_id=?', (bid,))
    if not cfg:
        return set()
    nid = _dept_node_of_board(cfg[0]['dept'], cfg[0]['dept_node_id'])
    if not nid:
        return set()
    try:
        nid = int(nid)
    except (TypeError, ValueError):
        return set()
    out = set()
    for r in dbq("""SELECT m.account AS account FROM org_appointments a
                    JOIN team_members m ON m.id=a.member_id
                    WHERE a.role_key='dept_head' AND IFNULL(m.account,'')<>''"""):
        if nid in _dept_head_scope_nodes(r['account']):
            out.add(r['account'])
    return out


def _parent_card_allowed_names(parent_id: str):
    """子事项层允许的**姓名**集合 = 父事项 owner+cc（2026-11-17 用户要求：
    子事项的负责人与参与人要仅能在父事项的负责人与参与人中选择）。
    cards 存姓名（';' 分隔）→ 直接姓名比对，无需账号映射。
    父事项不存在/已删除 → None（fail-open，与既有池口径一致）。"""
    if not (parent_id or '').strip():
        return None
    row = dbq('SELECT owner, cc FROM cards WHERE card_id=? AND deleted=0', (parent_id,))
    if not row:
        return None
    names = set()
    for k in ('owner', 'cc'):
        names |= {x.strip() for x in (row[0][k] or '').split(';') if x.strip()}
    return names


def _filter_acl_accounts(items, allowed):
    """账号列表按允许集合过滤 → (kept, removed)；allowed=None = 不限（原样通过）"""
    vals = [x.strip() for x in (items or []) if x and x.strip()]
    if allowed is None:
        return vals, []
    kept = [x for x in vals if x in allowed]
    removed = [x for x in vals if x not in allowed]
    return kept, removed


def _account_name_map():
    """account -> 成员姓名映射（team_members 绑定账号；供姓名/账号双向比对）"""
    return {r['account']: r['name'] for r in dbq(
        "SELECT account, name FROM team_members WHERE account <> ''")}


def _account_names(accs):
    """账号列表 → 姓名列表（提示文案用；未绑定回退账号）"""
    m = _account_name_map()
    return [m.get(a, a) for a in accs]


def _account_member_name(acc: str) -> str:
    """账号 → 成员姓名（提示文案用）。

    T-267i244-bis（用户 2026-12-09）：没有 team_members 档案的账号（内置 admin 等）
    不能直接回退账号名 —— 通知里出现「admin 邀请你…」等于没署名。管理员账号统一显示「管理员」。
    """
    if not acc:
        return ''
    rows = dbq('SELECT name FROM team_members WHERE account=? LIMIT 1', (acc,))
    if rows and rows[0]['name']:
        return rows[0]['name']
    u = dbq('SELECT role FROM users WHERE username=? LIMIT 1', (acc,))
    if u and (u[0]['role'] or '') == 'admin':
        return '管理员'
    return acc


# ==================== T-267i430 人员锚点层（用户 2026-12-15：人名调度一律以账号为锚点，界面统一显示中文姓名） ====================
# 唯一的「人」的 id 是 team_members.account；cards.owner/cc 现在按**账号**存储（历史数据可能仍是姓名，
# 所有入口都经过 _p_accs/_p_set 归一，所以新旧混存都能贯通取数）。展示时用 _p_names() 转回中文姓名。
def _people_split(s):
    """人名/账号串 → token 列表（; ； , ， 、 都算分隔）。"""
    return [x.strip() for x in re.split(r'[;；,，、]', str(s or '')) if x.strip()]


def _name_to_account_uniq():
    """姓名 → 账号（仅**唯一**姓名映射；重名不映射，避免张冠李戴）。"""
    bag = {}
    for r in dbq("SELECT name, account FROM team_members WHERE IFNULL(account,'')<>'' AND IFNULL(name,'')<>''"):
        bag.setdefault(r['name'], set()).add(r['account'])
    return {k: next(iter(v)) for k, v in bag.items() if len(v) == 1}


def _p_acc_tok(tok, a2n=None, n2a=None):
    """单个 token → 账号：已是账号保留；是唯一姓名 → 映射账号；都不是 → 原样（未知人，不丢数据）。"""
    t = str(tok or '').strip()
    if not t:
        return ''
    if a2n is None:
        a2n = _account_name_map()
    if t in a2n:
        return t
    if n2a is None:
        n2a = _name_to_account_uniq()
    return n2a.get(t, t)


def _p_accs(text):
    """任意人名/账号串 → 账号串（去重、有序、';' 连接）—— **写入存储用**。"""
    a2n = _account_name_map()
    n2a = _name_to_account_uniq()
    out = []
    for t in _people_split(text):
        a = _p_acc_tok(t, a2n, n2a)
        if a and a not in out:
            out.append(a)
    return ';'.join(out)


def _p_names(text):
    """账号/姓名串 → 中文姓名串 —— **只用于展示**（未匹配到账号的原样返回）。"""
    a2n = _account_name_map()
    return ';'.join(a2n.get(t, t) for t in _people_split(text))


def _p_labels(text):
    """T-267i436（用户 2026-12-17 17:04「要显示：人名（账号）」）：
    账号/姓名串 → 「姓名（账号）」串（展示用；只有姓名或查不到账号的原样返回）。"""
    a2n = _account_name_map()
    out = []
    for t in _people_split(text):
        nm = a2n.get(t)
        out.append('%s（%s）' % (nm, t) if (nm and nm != t) else t)
    return '；'.join(out)


def _p_set(text):
    """→ 账号集合（比较/判权用）。"""
    return set(_people_split(_p_accs(text)))


# ==================== 小组归属（T-267i154，2026-12-04 用户口径） ====================
# 业务规则：**板块负责人必须与看板负责人属于同一小组**；
#           **事项负责人不受此限**（事项允许跨组协作，卡片层不做同组校验）。
# 周报拉取（/api/weekly/pull）改为「板块负责人」口径后，读取侧与写入侧
# （create/update 板块）共用本组函数 —— 查询逻辑 / 权限判断 / 规则校验同源，
# 避免三处各写一套导致口径漂移。
_GROUP_TEXT_SPLIT = re.compile(r'[,;，；/]')


def _member_group_ids(who: str, _cache: dict = None) -> set:
    """账号（或姓名）→ 所属「组」节点 id 集合。

    两个来源取并集（与 _weekly_context 的组员判定同源）：
      ① 架构任命：org_appointments 挂在 group / **special** 节点上的任命（成员/组长）；
      ② 文本绑定：team_members.workgroups / departments 中出现组名
         （同名组按父部门消歧；无法消歧时不计入，避免误判）。
      T-267i210（用户 2026-12-07「专项小组的架构未在周报中生效」）：
      **专项小组也算「同组」** —— 专项组绑定看板时，看板负责人与板块负责人常常只共享
      这个专项组；不含 special 会让板块被「跨组配置」判为无效 → 周报拉取取不到专项事项。
    _cache：可选 dict，批量判定时复用查询结果。
    """
    who = (who or '').strip()
    if not who:
        return set()
    if _cache is not None and who in _cache:
        return _cache[who]
    rows = dbq('SELECT id, account, name, departments, workgroups FROM team_members'
               ' WHERE account=? OR name=?', (who, who))
    out = set()
    if rows:
        ids = [r['id'] for r in rows]
        marks = ','.join('?' * len(ids))
        out = {r['node_id'] for r in dbq(
            f"""SELECT a.node_id AS node_id FROM org_appointments a
                JOIN org_nodes n ON n.id=a.node_id
                WHERE a.member_id IN ({marks}) AND n.node_type IN ('group','special')
                  AND IFNULL(n.deleted,0)=0""", ids)}
        groups = dbq("SELECT id, name, parent_id FROM org_nodes"
                     " WHERE node_type IN ('group','special') AND IFNULL(deleted,0)=0")
        if groups:
            dept_name = {r['id']: r['name'] for r in
                         dbq("SELECT id, name FROM org_nodes WHERE node_type='dept'")}
            by_name = defaultdict(list)
            for g in groups:
                by_name[g['name']].append(g)
            for r in rows:
                names = {x.strip() for x in _GROUP_TEXT_SPLIT.split(
                    (r['departments'] or '') + ',' + (r['workgroups'] or '')) if x.strip()}
                if not names:
                    continue
                depts = {x.strip() for x in _GROUP_TEXT_SPLIT.split(r['departments'] or '') if x.strip()}
                for nm in names:
                    cands = by_name.get(nm) or []
                    if len(cands) == 1:
                        out.add(cands[0]['id'])
                    elif len(cands) > 1:      # 同名组（如两个「税务组」）：按父部门消歧
                        for g in cands:
                            if dept_name.get(g['parent_id']) in depts:
                                out.add(g['id'])
    if _cache is not None:
        _cache[who] = out
    return out


# ==================== 负责人 / 参与人互斥（T-267i163，2026-12-05 用户口径） ====================
# 规则：一个用户成为负责人后，**自动从参与人中除名**（后端静默执行，无提示）。
# 组件为唯一实现：看板 / 板块 / 事项 / 子事项 的所有写入路径统一调用，
# 保证不变量「owner ∩ participants = ∅」；分隔符：账号层 ','、姓名层 ';'。
_OWNER_PART_SPLIT = re.compile(r'[;；,]')


def _excl_owner_from_parts(owner_val: str, parts_val: str, sep: str = ';') -> str:
    """负责人从参与人中除名 → 清洗后的参与人字符串（保持原顺序、去重）。"""
    owners = {x.strip() for x in _OWNER_PART_SPLIT.split(owner_val or '') if x.strip()}
    if not owners:
        return parts_val or ''
    parts = [x.strip() for x in _OWNER_PART_SPLIT.split(parts_val or '') if x.strip()]
    kept = [p for p in dict.fromkeys(parts) if p not in owners]
    return sep.join(kept)


def _excl_owner_pair(owner_val: str, parts_val: str, sep: str = ';'):
    """双向互斥：返回 (去重后的负责人, 已剔除负责人的参与人)。owner 为空则 parts 原样。"""
    owners = [x.strip() for x in _OWNER_PART_SPLIT.split(owner_val or '') if x.strip()]
    owner_val = sep.join(dict.fromkeys(owners)) if owners else ''
    return owner_val, _excl_owner_from_parts(owner_val, parts_val, sep)


GROUP_SAME_REQUIRED_MSG = '板块负责人必须与看板负责人属于同一小组'
DEPT_HEAD_CANNOT_OWN_COL_MSG = '部门长不能担任自己管辖架构下看板下的板块负责人，请改由本组组长或组员担任'
# T-267i184（2026-12-07 用户口径）：部门长不得兼任**自己架构下**任何看板/板块负责人（事项除外）
BOARD_HEAD_CANNOT_OWN_MSG = '部门长不能担任自己管辖架构下看板的负责人，请改由本部门其他成员担任'
FLOW_ROLE_CONFLICT_MSG = '流程岗位不得兼任（文书类除外）：该成员已担任其他流程岗位'


def _dept_head_board_in_scope(board_id: str, account: str) -> bool:
    """该账号是部门长，且看板归属节点落在其管辖架构（部门子树）内。"""
    co = (account or '').strip()
    if not co:
        return False
    scope = _dept_head_scope_nodes(co)
    if not scope:
        return False
    cfg = dbq('SELECT dept, dept_node_id FROM board_config WHERE board_id=?', (board_id,))
    nid = _dept_node_of_board(cfg[0]['dept'], cfg[0]['dept_node_id']) if cfg else 0
    if not nid:
        return False
    try:
        return int(nid) in scope
    except (TypeError, ValueError):
        return False


def _can_set_column_owner(username: str, board_id: str) -> bool:
    """T-267i332（用户 2026-12-11「板块负责人只能是部门长设定，这个要例外处理」）：
    板块负责人的任命权**只归本部门长**（看板归属节点在其管辖架构内）+ 管理员/超管。
    看板负责人、板块负责人本人都不能自行改派（例外规则，高于常规层级判定）。"""
    if not username:
        return False
    if username == SUPER_ADMIN or is_admin(username):
        return True
    try:
        return _dept_head_board_in_scope(board_id, username)
    except Exception:
        return False


def _dept_head_board_error(board_id: str, account: str) -> str:
    """T-267i184：看板负责人 = 部门长且看板在其架构下 → 拒绝文案（空=通过）。"""
    return BOARD_HEAD_CANNOT_OWN_MSG if _dept_head_board_in_scope(board_id, account) else ''


def _dept_head_scope_nodes(account: str) -> set:
    """账号作为部门长的管辖节点集合（dept_head 任命节点 + 其全部后代）。"""
    rows = dbq("""SELECT a.node_id AS node_id FROM org_appointments a
                  JOIN team_members m ON m.id=a.member_id
                  WHERE m.account=? AND a.role_key='dept_head'""", (account,))
    if not rows:
        return set()
    out = set()
    for r in rows:
        nid = int(r['node_id'] or 0)
        if not nid:
            continue
        out.add(nid)
        out |= _org_node_descendants(nid)
    return out


def _column_owner_dept_error(board_id: str, col_owner: str) -> str:
    """部门长不能担任**自己管辖架构下看板**的板块负责人（T-267i159 收窄，2026-12-05 用户口径）。

    判定：看板归属部门节点（board_config.dept_node_id，失效时按归属部门名回退）
    ∈ 该账号 dept_head 任命节点及其全部后代 → 拒绝；
    跨部门看板、看板未配置归属、无法判定 → 放行。
    """
    co = (col_owner or '').strip()
    if not co:
        return ''
    # T-267i184：与「看板负责人」共用同一套架构归属判定，避免两处口径漂移
    return DEPT_HEAD_CANNOT_OWN_COL_MSG if _dept_head_board_in_scope(board_id, co) else ''


def _column_owner_reject_error(board_id: str, col_owner: str, _cache: dict = None) -> str:
    """板块负责人统一校验（写入 / 读侧共用）：先查岗位（部门长），再查同组。"""
    return (_column_owner_dept_error(board_id, col_owner)
            or _column_owner_group_error(board_id, col_owner, _cache))


def _column_owner_group_error(board_id: str, col_owner: str, _cache: dict = None) -> str:
    """校验板块负责人与看板负责人是否同一小组 → '' = 通过，否则返回提示文案。

    放行情形（无法比对，不阻塞存量数据）：
      · 未设置板块负责人（清空/不传该字段）
      · 看板未设置负责人
      · 任一方查不到小组归属（部门长 / 中心骨干 / 未建账号的外部人员等）
    仅当双方都能判定小组且**无交集**时判为冲突。
    """
    co = (col_owner or '').strip()
    if not co:
        return ''
    row = dbq('SELECT board_name, owner FROM boards WHERE board_id=?', (board_id,))
    if not row:
        return ''
    bo = (row[0]['owner'] or '').strip()
    if not bo:
        return ''
    # T-267i245：跨组协同人员本就是「跨组」身份 —— 不参与「板块负责人须与看板负责人同组」校验
    if co in _board_collab_accounts(board_id):
        return ''
    gc = _member_group_ids(co, _cache)
    gb = _member_group_ids(bo, _cache)
    if not gc or not gb or (gc & gb):
        return ''
    gname = {r['id']: r['name'] for r in
             dbq("SELECT id, name FROM org_nodes WHERE node_type IN ('group','special')")}
    gb_txt = '、'.join(sorted({gname.get(x, '') for x in gb if gname.get(x)})) or '其他小组'
    gc_txt = '、'.join(sorted({gname.get(x, '') for x in gc if gname.get(x)})) or '其他小组'
    return (f'{GROUP_SAME_REQUIRED_MSG}：看板负责人「{_account_member_name(bo)}」属{gb_txt}，'
            f'板块负责人「{_account_member_name(co)}」属{gc_txt}')


def _dept_names():
    """架构中的部门名称集合（架构为空时回退到历史固定清单）。"""
    names = {r['name'] for r in _dept_nodes()}
    return names or set(DEPT_ORDER)


def _dept_order():
    """目录树展示用的部门顺序（2026-11-09 #103 改版）：

    跟随【架构管理】的节点排序（org_nodes.sort，上移/下移维护）——
    架构管理界面从上到下的顺序 = 目录界面从左上到右下的顺序。
    架构为空时回退到历史固定清单 DEPT_ORDER（兼容初始化前）。
    """
    names = [r['name'] for r in _dept_nodes()]
    if not names:
        return list(DEPT_ORDER)
    return list(dict.fromkeys(names))     # 去重保序（同名节点只出现一次）



def _dept_node_of_board(dept, dept_node_id, nmap=None):
    """看板归属节点 id。**归属部门名称是回退依据**：id 失效（节点已被删）时按名解析。

    T-247（2026-11-26 用户指出）：board_config.dept_node_id 可能残留**已删除架构节点**的 id
    （例：「展示案例」dept='财务中心'、dept_node_id=970199，而该节点早已不存在）。
    只按裸 id 归组 → 看板掉进幻影桶：既不在任何架构作用域（方案配置里看不到），
    又被判成「未配置架构」（当公共看板）。所以凡是"按归属归组/判权限"的地方都走这里。

    返回 0 = 真正未配置（id 与名称都解析不到任何节点）。
    同名节点时优先中心 → 部门 → 小组 → 专项组，再按最小 id。
    """
    if nmap is None:
        nmap = {r['id']: dict(r) for r in dbq('SELECT id, name, node_type FROM org_nodes')}
    try:
        nid = int(dept_node_id or 0)
    except (TypeError, ValueError):
        nid = 0
    if nmap.get(nid):
        # id 真实存在就照用 —— 看板也可能挂在小组 / 专项组节点上（t244 夹具口径），
        # 这里只负责"失效 id"的回退，不替业务层决定谁能挂看板。
        return nid
    name = (dept or '').strip()
    if not name:
        return 0
    cands = [i for i, x in nmap.items() if x['name'] == name]
    if not cands:
        return 0
    _order = {'center': 0, 'dept': 1, 'group': 2, 'special': 3}
    cands.sort(key=lambda i: (_order.get(nmap[i]['node_type'], 9), i))
    return cands[0]


def _dept_owned_boards():
    """{架构节点 id: set(board_id)} —— 看板按「归属部门」的归属关系。

    T-247：dept_node_id 失效时按归属部门名回退（_dept_node_of_board），
    否则看板会算进一个不存在的节点：方案配置 / 综合看板 / 架构树都看不到它。
    """
    out = defaultdict(set)
    nmap = {r['id']: dict(r) for r in dbq('SELECT id, name, node_type FROM org_nodes')}
    for r in dbq('SELECT board_id, dept, dept_node_id FROM board_config'):
        nid = _dept_node_of_board(r['dept'], r['dept_node_id'], nmap)
        if nid:
            out[nid].add(r['board_id'])
    return out


def _org_node_map():
    # T-267i115：软删除节点不参与权限链 / 祖先计算（否则已删部门仍会继承出负责人权限）
    return {r['id']: dict(r) for r in
            dbq('SELECT id, name, node_type, parent_id, wg_id FROM org_nodes'
                ' WHERE IFNULL(deleted,0)=0')}


def _dept_ancestor_of_node(node_id, nmap=None):
    """节点的最近部门层级祖先（自身若是中心/部门则取自身）。找不到返回 None。"""
    nmap = nmap or _org_node_map()
    cur = nmap.get(node_id)
    guard = 0
    while cur and guard < 20:
        guard += 1
        if cur['node_type'] in ('center', 'dept'):
            return cur
        cur = nmap.get(cur['parent_id']) if cur.get('parent_id') else None
    return None


def _member_authority_nodes(username):
    """该成员的**权威组织节点**集合（架构管理优先）。

    数据来源与优先级：
      ① org_appointments（【架构管理】的「任命」）—— 唯一权威源；
      ② team_members.workgroups（【人员与账号管理】的「工作组选择」）——
         仅当该成员在架构管理里**没有任何任命**时才作为回退。

    返回 (node_ids:set, source:str)
      source: 'org' = 来自架构管理任命
              'legacy' = 回退旧工作组字段
              'none' = 无任何归属
    node_ids 是 org_nodes.id 集合；小组节点向上取最近的部门/中心祖先。
    """
    nmap = _org_node_map()
    node_ids = set()
    member_ids = [r['id'] for r in
                  dbq('SELECT id FROM team_members WHERE account=? OR name=?', (username, username))]
    # ---- ① 架构管理任命（权威）----
    if member_ids:
        marks = ','.join('?' * len(member_ids))
        for r in dbq(f'SELECT DISTINCT node_id FROM org_appointments WHERE member_id IN ({marks})',
                     member_ids):
            node_ids.add(r['node_id'])
    if node_ids:
        scope = set()
        for nid in node_ids:
            anc = _dept_ancestor_of_node(nid, nmap)
            if anc:
                scope.add(anc['id'])
        return scope, 'org'
    # ---- ② 回退：旧 workgroups 字段 ----
    wg_by_name = {r['name']: r['id'] for r in dbq('SELECT id, name FROM workgroups')}
    node_by_wg = {n['wg_id']: n['id'] for n in nmap.values() if n.get('wg_id')}
    for r in dbq('SELECT workgroups FROM team_members WHERE account=? OR name=?', (username, username)):
        for nm in (r['workgroups'] or '').split(';'):
            nm = nm.strip()
            if not nm:
                continue
            nid = node_by_wg.get(wg_by_name.get(nm, 0))
            if nid:
                node_ids.add(nid)
    scope = set()
    for nid in node_ids:
        anc = _dept_ancestor_of_node(nid, nmap)
        if anc:
            scope.add(anc['id'])
    return scope, ('legacy' if scope else 'none')


def _member_workgroup_names(username):
    """该成员的工作组名称列表（按同一优先级推导）。

    ① 成员在架构管理里有任命 → 用其任命的**小组/部门节点**名称（权威）；
    ② 否则回退 team_members.workgroups（旧字段）。

    架构管理里「任命到部门/中心」的成员，其 workgroups 字段可能为空，
    但按权威源应视为归属该部门/中心 —— 这里返回对应节点名，
    供 _group_boards 做「祖先部门传导」计算。
    """
    nmap = _org_node_map()
    member_ids = [r['id'] for r in
                  dbq('SELECT id FROM team_members WHERE account=? OR name=?', (username, username))]
    if member_ids:
        marks = ','.join('?' * len(member_ids))
        rows = dbq(f"SELECT DISTINCT n.name, n.node_type, n.wg_id, n.parent_id"
                   f" FROM org_appointments a JOIN org_nodes n ON n.id=a.node_id"
                   f" WHERE a.member_id IN ({marks})", member_ids)
        if rows:
            # 权威源：按 org_nodes 树取该成员所属节点的**工作组的祖先链**
            names = []
            by_id = {r['id']: r for r in dbq('SELECT id, name, parent_id FROM workgroups')}
            for r in rows:
                # 该节点自身的 workgroups 名
                wg_name = ''
                if r['wg_id']:
                    wr = by_id.get(r['wg_id'])
                    if wr:
                        wg_name = wr['name']
                if wg_name and wg_name not in names:
                    names.append(wg_name)
            return names, 'org'
    row = dbq('SELECT workgroups FROM team_members WHERE account=?', (username,))
    if row and row[0]['workgroups']:
        return [g.strip() for g in row[0]['workgroups'].split(';') if g.strip()], 'legacy'
    return [], 'none'


def _member_appointed_nodes(username):
    """该成员**直接被任命到的**架构节点 id 集合（不做向上提升）。

    与 _member_authority_nodes 的区别：
      · _member_authority_nodes：把小组节点**提升**到最近的部门/中心祖先，
        用于回答「这个成员属于哪个部门」（展示用）；
      · 本函数：保留**原始任命节点**，用于权限判定 ——
        因为「小组的成员」与「部门的成员」可见的看板**不同**：
          · 任命到部门(dept)/中心(center) → 可见该节点**自己拥有**的看板；
          · 任命到小组(group)             → 可见该小组**自己绑定**的看板
            （workgroups.boards，没绑定就是没有），
            **不继承父部门的看板** ← 2026-11-02 修复（见 _dept_stage_boards）

    返回 (node_ids:set, source:str)；source 同 _member_authority_nodes。
    """
    nmap = _org_node_map()
    node_ids = set()
    member_ids = [r['id'] for r in
                  dbq('SELECT id FROM team_members WHERE account=? OR name=?', (username, username))]
    if member_ids:
        marks = ','.join('?' * len(member_ids))
        for r in dbq(f'SELECT DISTINCT node_id FROM org_appointments WHERE member_id IN ({marks})',
                     member_ids):
            node_ids.add(r['node_id'])
        if node_ids:
            return node_ids, 'org'
    # 回退：旧 workgroups 字段 → 映射到对应 org_nodes
    wg_by_name = {r['name']: r['id'] for r in dbq('SELECT id, name FROM workgroups')}
    node_by_wg = {n['wg_id']: n['id'] for n in nmap.values() if n.get('wg_id')}
    for r in dbq('SELECT workgroups FROM team_members WHERE account=? OR name=?', (username, username)):
        for nm in (r['workgroups'] or '').split(';'):
            nm = nm.strip()
            if not nm:
                continue
            nid = node_by_wg.get(wg_by_name.get(nm, 0))
            if nid:
                node_ids.add(nid)
    return node_ids, ('legacy' if node_ids else 'none')


def _member_dept_scope(username):
    """成员的归属部门范围（部门层级节点 id 集合）。

    **架构管理优先**：org_appointments（任命）为唯一权威源；
    该成员在架构管理里无任何任命时，才回退 team_members.workgroups（旧字段）。
    详见 _member_authority_nodes。
    """
    scope, _src = _member_authority_nodes(username)
    return scope


def _board_touches_user(board_id, username):
    """T-267i273（用户 2026-12-09「组员身份可见的看板也一并收窄」）：看板是否与本人有**具体关系**。

    关系 = 看板负责人 / 参与人 / 跨组协同 / 板块负责人 / 事项负责人或参与人（账号或姓名命中）。
    仅「同组」不再自动可见。
    """
    nm = ''
    for r in dbq('SELECT name FROM team_members WHERE account=?', (username,)):
        nm = r['name'] or ''
        break
    names = {x for x in (username, nm) if x}
    b = dbq('SELECT owner, participants, collab_accounts FROM boards WHERE board_id=?', (board_id,))
    if not b:
        return False
    row = b[0]
    def _hit(v):
        return bool(names & {x.strip() for x in (v or '').replace('；', ',').replace(';', ',').split(',') if x.strip()})
    if (row['owner'] or '').strip() in names:
        return True
    if _hit(row['participants']) or _hit(row['collab_accounts']):
        return True
    _sp = _special_board_members(board_id)   # T-267i280：专项看板的组员视同参与人
    if _sp is not None and username in _sp:
        return True
    for c in dbq('SELECT owner FROM board_columns WHERE board_id=?', (board_id,)):
        if _hit(c['owner']):
            return True
    for c in dbq('SELECT owner, cc FROM cards WHERE board_id=? AND IFNULL(deleted,0)=0', (board_id,)):
        if _hit(c['owner']) or _hit(c['cc']):
            return True
    return False


def _dept_stage_boards(username):
    """第一层过滤（归属部门）：成员可见的看板集合。

    规则（**fail-closed**：本层永远返回显式集合，不再用 None 兼表「全部」）：
      1) 成员**挂靠部门**的看板 —— 该部门拥有的看板对成员可见；
         ⚠️ **小组(group)不按父部门算**（2026-11-02 修复）：
            小组成员的可见范围 = 该小组**自己绑定**的看板，
            小组没绑定 = 没有。详见下方注释。
      2) 中心级归属的看板 —— 对全员展示（财务中心 = 管理层全范围）；
      3) 未归属部门的看板 —— 全员可见（对应目录树里的「未配置」节点）；
      4) 成员挂靠的是中心 → 管理层全范围（全部看板）；
      5) 成员**没有任何架构归属**（无任命、无工作组）→ 只能看公共看板，
         其余一律不可见 —— 无授权即不可见（此前这里返回 None ＝「不收窄」，
         与账号默认 allowed_boards='*' 叠加后，普通账号反而能看到全部看板）。
    """
    all_ids = _all_board_ids()
    owner = {}                          # board_id → 归属部门节点 id
    _nmap_u = {r['id']: dict(r) for r in dbq('SELECT id, name, node_type FROM org_nodes')}
    for r in dbq('SELECT board_id, dept, dept_node_id FROM board_config'):
        # T-247：id 失效时按归属部门名回退，否则中心看板会被当成「未配置」公共看板
        owner[r['board_id']] = _dept_node_of_board(r['dept'], r['dept_node_id'], _nmap_u)
    public = set()                      # 公共看板：**未归属部门**的看板
    # ⚠️ 2026-11-05 用户规则修订：归属中心（财务中心）的看板**不再全员可见** ——
    #    「当用户既不是看板负责人也不是参与人时，该看板对用户不可见」。
    #    中心归属看板与其他看板一样走任命链（负责人/参与人/架构负责人负责范围）。
    #    组织架构不受影响：中心节点在目录树恒显示（见 /api/me 的 dept_list），
    #    只是点进去的看板列表按可见性过滤（可能为空）。
    for bid in all_ids:
        if not owner.get(bid, 0):
            public.add(bid)
    # ⚠️ **用「原始任命节点」而不是「向上提升后的部门」**（2026-11-02 修复）
    #
    # 此前 scope 来自 _member_authority_nodes()，它把**小组节点提升**到最近的
    # 部门祖先 → 小组（费用组/税务组）的成员被当成「核算部的成员」，
    # 继承了核算部拥有的**全部看板**。
    # 但小组既然**没有绑定任何看板**（workgroups.boards 为空），
    # 它的成员就**不该看到那些看板** —— 小组成员与部门成员的可见范围必须不同。
    #
    # 分节点类型语义（2026-11-05 用户修订）：
    #   · 任命到小组(group) → 该小组**自己绑定**的看板
    #     （workgroups.boards；没绑定 = 没有），**不继承父部门**；
    #   · 任命到部门(dept) → **不再自动继承部门拥有的看板**（用户规则：
    #     「不是看板负责人或参与人，看板不可见」）—— 部门看板对普通部门成员
    #     关闭，可见性走：看板负责人/参与人、架构负责人负责范围、组绑定；
    #   · 任命到中心(center) → 管理层全范围（财务中心全员可见语义）。
    scope = _member_appointed_nodes(username)[0]
    if not scope:
        return public                   # 无架构归属 → 只能看公共看板
    nmap = _org_node_map()
    owned = _dept_owned_boards()
    wg_by_id = {r['id']: dict(r) for r in dbq('SELECT id, boards FROM workgroups')}
    # 挂靠中心 = 管理层全范围（中心层仍然优先）
    # ⚠️ T-267i300（用户 2026-12-10「kpl 作为中心文书不该具备这么多看板权限，可见收束到综合看板」）：
    #   中心节点上的任命**不再一律**放大到全量 —— 只有**负责人级**岗位（中心负责人 / 总经理）
    #   才是「管理层全范围」；中心文书、部门文书等职能岗位不因挂靠中心而获得看板可见性，
    #   文书要看全量内容走【文书版面】（综合看板）。
    _center_mgr = False
    for nid in scope:
        if nmap.get(nid, {}).get('node_type') != 'center':
            continue
        _rks = {r['role_key'] for r in dbq(
            '''SELECT a.role_key AS role_key FROM org_appointments a
               JOIN team_members m ON m.id=a.member_id
               WHERE m.account=? AND a.node_id=?''', (username, nid))}
        if _rks & {'center_head', 'gm'}:
            _center_mgr = True
            break
    if _center_mgr:
        return set(all_ids)
    visible = set(public)
    for nid in scope:
        node = nmap.get(nid)
        if not node:
            continue
        if node.get('node_type') == 'dept':
            # 2026-11-05：部门成员不再自动继承部门看板（规则见上）
            continue
        _bound = _node_bound_boards(node, owned, wg_by_id)
        # T-267i273（用户 2026-12-09）：**只是组员**（该节点上无组长任命）时，
        #   组绑定的看板不再整体可见 —— 只保留与本人有具体关系（负责人/参与人/协同/
        #   板块负责人/事项负责人或参与人）的看板。组长仍按负责范围看全组看板。
        _roles = {r['role_key'] for r in dbq(
            '''SELECT a.role_key AS role_key FROM org_appointments a
               JOIN team_members m ON m.id=a.member_id
               WHERE m.account=? AND a.node_id=?''', (username, nid))}
        if _roles and 'group_leader' not in _roles:
            _bound = {b for b in _bound if _board_touches_user(b, username)}
        visible |= _bound
    return visible


def _group_boards(username: str):
    """第三层过滤（工作组绑定）：成员**所属节点自己**的显式看板绑定。

    返回 set(board_id) = 已配置白名单（按它**再收窄**）；
    返回 None = 未配置绑定（不收窄，跟随前两层的结果）。

    ⚠️ **不再沿父链向上收集**（2026-11-02 修复）：
       此前会沿 workgroups 父链一路向上收，导致
       「费用组成员」拿到「核算部」上绑的看板、「核算部成员」拿到「财务中心」旁的绑定。
       节点的绑定**只属于该节点自己** —— 与 _node_bound_boards 的分类型口径一致：
         · 部门/中心 → 该节点自己拥有的看板（归第一层 _dept_stage_boards 管）
         · 小组     → 该小组自己勾选的看板（workgroups.boards；没勾 = 没有）

    ⚠️ 与第一层（_dept_stage_boards）的分工（2026-11-02 澄清）：
       · 第一层：算「成员被任命到的节点**各自**拥有/绑定了哪些看板」→ 并集，**放大**；
         小组节点的绑定在这里就已经生效（_node_bound_boards）。
       · 本层：**账号级显式白名单**（收窄）——
         成员被任命到小组且该小组勾选了看板 → 该白名单把可见范围**限制**到这些看板。
       两者语义相反，不可混用；小组成员既能看到本组绑定的看板，
       又不会因为「同部门的其他人能看到更多」而越权。
    """
    if is_admin(username):
        return None
    # 架构管理优先：成员在架构管理里有任命时，用其**被任命到的节点**；
    # 否则回退旧 workgroups 字段。
    node_ids, _src = _member_appointed_nodes(username)
    merged = set()
    bound = False
    if node_ids:
        nmap = _org_node_map()
        wg_by_id = {r['id']: dict(r) for r in dbq('SELECT id, boards FROM workgroups')}
        for nid in node_ids:
            node = nmap.get(nid)
            if not node:
                continue
            # 只取**小组节点自己的**显式绑定（部门/中心的归属看板归第一层管）
            if node.get('node_type') != 'group':
                continue
            raw = (wg_by_id.get(node.get('wg_id') or 0, {}).get('boards') or '').strip()
            if raw == '*':
                return None  # 显式绑定全部 → 本层不收窄
            if raw:
                bound = True
                merged |= {x for x in raw.split(',') if x}
    else:
        # 回退：旧 workgroups 字段（只有旧字段、没有架构任命时）
        names, _src = _member_workgroup_names(username)
        all_rows = dbq('SELECT id, name, parent_id, boards FROM workgroups')
        by_name = {r['name']: r for r in all_rows}
        for nm in names:
            cur = by_name.get(nm)
            if not cur:
                continue
            b = (cur['boards'] or '').strip()
            if b == '*':
                return None
            if b:
                bound = True
                merged |= {x for x in b.split(',') if x}
    return merged if bound else None


def _owner_participant_boards(username: str) -> set:
    """看板负责人/参与人层（2026-11-05 用户规则）：

    「不是看板负责人或参与人，看板不可见」—— 我是某看板的负责人
    （boards.owner）或参与人（boards.participants 含我）→ 该看板可见。
    """
    out = set()
    for r in dbq('SELECT board_id, owner, participants, collab_accounts FROM boards'):
        if board_owner(r['board_id']) == username:
            out.add(r['board_id'])
            continue
        _sp = _special_board_members(r['board_id'])
        if _sp is not None:
            if username in _sp:
                out.add(r['board_id'])
                continue
        else:
            parts = (r['participants'] or '')
            if username in [x.strip() for x in parts.split(',') if x.strip()]:
                out.add(r['board_id'])
                continue
        # T-267i238：跨组协同人员（双方审批通过后）→ 与看板参与人同效
        if username in [x.strip() for x in (r['collab_accounts'] or '').split(',') if x.strip()]:
            out.add(r['board_id'])
    return out


def _arch_scope_boards(username: str, dept_boards: set) -> set:
    """架构授权集（2026-11-05 用户规则重写）：

    可见 = 公共看板（归属财务中心/未归属，第一层已含）
         ∪ 我负责范围的看板（架构负责人：节点 + 全部后代）
         ∪ 我是看板负责人/参与人 的看板
    （部门归属不再自动开放部门看板；组绑定由第一层按任命的组节点并入；
     原「组级白名单收窄」随部门继承取消而失去意义，一并移除 ——
     「最高权限」原则由模型本身保证：各来源全部取并集。）
    """
    boards = set(dept_boards)
    # ② 负责范围层：负责人额外拥有其负责范围（节点 + 全部后代）绑定的看板
    boards |= _leader_scope_boards(username)
    # ③ 看板负责人/参与人层
    boards |= _owner_participant_boards(username)
    return boards

# ---------------- 负责人（owner）----------------
# ⚠️ **语义在 2026-11-02 修订过（原为 ACL「仅负责人可见」）：**
#
#   owner（负责人）= **看板 / 板块的管理权**，**不再收窄可见性**。
#     · 看板负责人 → 有权修改该看板的基本信息（归属部门 / 属性 / 状态 / 备注）
#     · 板块负责人 → 在【板块编辑】里配置，有权修改该板块基本信息
#   · **谁能看见某个看板** → 统一由【架构管理】的看板绑定决定
#     （部门归属 + 负责人负责范围 + 工作组绑定），与 owner 无关。
#   · **参与人（participants）机制整体下线** —— 权限来源收敛为单一出处，
#     避免出现「两套可见性规则互相打架」的历史包袱。
#
# ⚠️ 为什么 owner 存**账号**而不是姓名：账号是登录唯一标识，
#    姓名可能重复或被改。展示时由 _member_display_name 映射成「姓名(账号)」。
def board_owner(board_id: str) -> str:
    """看板负责人账号（**实时**：绑定小组 → 该组组长；未绑定 → 存量 owner）。

    T-267i281（用户 2026-12-10「架构-看板-板块-事项的负责人/参与人/协同人都要实时」）：
    负责人不再是「绑定那一刻写进 boards.owner 的快照」，而是每次读都按架构算 ——
    组长换人、小组换绑，立刻生效，无需任何同步动作。
    """
    try:
        g = _board_group_node(board_id)
    except Exception:
        g = None
    if g:
        ld = _board_group_leader(g['id'])
        return ((ld['account'] if ld else '') or '').strip()
    row = dbq('SELECT owner FROM boards WHERE board_id=? LIMIT 1', (board_id,))
    return (row[0]['owner'] or '').strip() if row else ''


def column_owner(col_key: str) -> str:
    """板块负责人账号（无则空串）"""
    row = dbq('SELECT owner FROM board_columns WHERE col_key=? LIMIT 1', (col_key,))
    return (row[0]['owner'] or '').strip() if row else ''


def is_board_manager(username: str, board_id: str) -> bool:
    """该账号是否可管理该看板的基本信息：管理员，或该看板的负责人"""
    if is_admin(username):
        return True
    o = board_owner(board_id)
    return bool(o) and o == username


def is_column_manager(username: str, col_key: str) -> bool:
    """该账号是否可管理该板块的基本信息：管理员，或该板块的负责人"""
    if is_admin(username):
        return True
    o = column_owner(col_key)
    return bool(o) and o == username


def _acl_set(raw) -> set:
    """（兼容保留）解析逗号/分号分隔的名单 → 集合。参与人机制已下线，仅供旧数据清理用。"""
    if not raw:
        return set()
    return {x.strip() for x in str(raw).replace(';', ',').split(',') if x.strip()}



# ---------------- 数据不变量：每板块至少一个事项 ----------------
# 用户 2026-11-02 要求：「每个板块至少保留一个事项，没有的就删除；
#   看板若无任何板块、或所有板块都被清理为空，则一并删除该看板。」
#
# 本函数在**删除事项之后**调用，保证不变量持续成立；
# 一次性全量清理由 ops/cleanup_empty.py 负责（幂等，可重复跑）。
def cleanup_empty_columns_and_boards() -> dict:
    """删除空板块与空看板（运行时调用，幂等）

    判定口径：事项按 **column_id** 匹配板块（column_id 是权威标识）；
    column_id 为空的历史脏数据不计入任何板块 —— 它们本就不属于任何板块，
    不应让空板块被误判为「非空」。

    ⚠️ 顺序不能颠倒：先删空板块，再据此判断哪些看板变成空看板。
    ⚠️ 「板块全被清理为空」的看板：若它还残留未删事项（板块外的孤儿事项），
       **不删看板** —— 那些事项会无处安放，删看板等于连带删数据。
    """
    dead_cols = [dict(r) for r in dbq("""
        SELECT bc.col_key, bc.board_id, bc.column_id FROM board_columns bc
        WHERE bc.column_id <> '' AND NOT EXISTS (
            SELECT 1 FROM cards cd WHERE cd.deleted = 0 AND cd.column_id = bc.column_id
        )
    """)]
    dead_by_board = {}
    for c in dead_cols:
        dead_by_board.setdefault(c['board_id'], set()).add(c['column_id'])

    deleted_cols = 0
    for c in dead_cols:
        dbe('DELETE FROM board_columns WHERE col_key=?', (c['col_key'],))
        # 板块评论/操作记录随板块清除（T-0188；操作记录 2026-11-13）
        dbe('DELETE FROM column_comments WHERE col_key=?', (c['col_key'],))
        dbe('DELETE FROM column_actions WHERE col_key=?', (c['col_key'],))
        deleted_cols += 1

    # 看板判定：剩余板块数为 0 且无未删事项 → 空看板
    dead_boards = []
    for r in dbq('SELECT board_id, board_name FROM boards'):
        bid = r['board_id']
        total = dbq('SELECT COUNT(*) n FROM board_columns WHERE board_id=?', (bid,))[0]['n']
        dead = len(dead_by_board.get(bid, set()))
        if total - dead > 0:
            continue                        # 还有存活板块 → 保留
        cards = dbq('SELECT COUNT(*) n FROM cards WHERE deleted=0 AND board_id=?', (bid,))[0]['n']
        if cards > 0:
            continue                        # 还有事项（板块外的孤儿）→ 保留看板
        dead_boards.append((bid, r['board_name']))

    deleted_boards = 0
    for bid, bname in dead_boards:
        dbe('DELETE FROM column_comments WHERE col_key IN (SELECT col_key FROM board_columns WHERE board_id=?)', (bid,))
        dbe('DELETE FROM column_actions WHERE col_key IN (SELECT col_key FROM board_columns WHERE board_id=?)', (bid,))
        dbe('DELETE FROM board_columns WHERE board_id=?', (bid,))
        dbe('DELETE FROM board_config WHERE board_id=?', (bid,))
        dbe('DELETE FROM boards WHERE board_id=?', (bid,))
        deleted_boards += 1

    return {'deleted_columns': deleted_cols, 'deleted_boards': deleted_boards}


def _collab_dept_boards(username):
    """T-013d：协作部门授权集 —— 用户担任**部门负责人**的部门，若被某看板
    配置为「协作部门」（仅中心级归属看板可配），该看板对其可见。

    纯可见授权：不写入任何 participants/owner 存储（界面上不显示在参与人
    名单里）；编辑/管理等其余权限完全按既有配置判定。
    """
    dept_ids = {n['id'] for n in _org_leader_nodes(username) if n['node_type'] == 'dept'}
    if not dept_ids:
        return set()
    out = set()
    for r in dbq("SELECT board_id, collab_depts FROM board_config WHERE IFNULL(collab_depts,'')!=''"):
        try:
            ids = {int(x) for x in (r['collab_depts'] or '').split(',') if x.strip()}
        except Exception:
            continue
        if ids & dept_ids:
            out.add(r['board_id'])
    return out


def _arch_head_nodes(dbq, username):
    """#205ad-cis 新建看板口径：**部门负责人及以上**的负责节点（排除小组组长）。

    来源与 perm._arch_leader_nodes 相同（org_appointments 负责岗位 + org_nodes.owner
    显式配置），但排除小组节点 —— 组长（group_leader）不视为「架构负责人」，
    无新建看板权限（2026-11-19 用户确认：林姝言[成本组组长]不应看到「＋ 新建看板」）。
    注意：perm 体系里组长仍是 LV_ARCH_OWNER（板块/事项等架构层判定不变），本收窄
    仅作用于新建看板这一项。
    """
    nodes = _arch_leader_nodes(dbq, username)
    if not nodes:
        return set()
    nmap = {r['id']: dict(r) for r in dbq('SELECT id, node_type FROM org_nodes')}
    return {nid for nid in nodes if nmap.get(nid, {}).get('node_type') != 'group'}


def _archived_board_ids():
    """#205ad 封存看板集合（boards.archived=1）。

    封存语义：不对外展示（普通视图 / tabs / 搜索 / 导出 / 统计一律不可见），
    仅【看板管理】页可见（GET /api/boards?include_archived=1 与
    GET /api/board-config）。数据操作仍受既有权限体系约束。
    """
    try:
        return {r['board_id'] for r in dbq('SELECT board_id FROM boards WHERE archived=1')}
    except Exception:
        return set()   # 库尚未迁移（无 archived 列）时按「无封存」处理


def _unbind_board_from_workgroups(bid: str) -> int:
    """T-267i155：把看板从所有工作组挂靠关系（workgroups.boards）中移除。

    封存看板 = 不再属于任何架构节点的挂靠范围（与「删除架构 → 看板封存 + 解绑」
    同一语义，用户 2026-12-04 反馈：封存后架构管理仍显示「看板：xxx」）。
    返回被解绑的工作组数量；'*'（顶层全量）表示全部看板，不是具体挂靠，不动。
    """
    n = 0
    for r in dbq('SELECT id, boards FROM workgroups'):
        raw = (r['boards'] or '').strip()
        if not raw or raw == '*':
            continue
        items = [x for x in raw.split(',') if x]
        kept = [x for x in items if x != bid]
        if len(kept) != len(items):
            dbe('UPDATE workgroups SET boards=? WHERE id=?', (','.join(kept), r['id']))
            n += 1
    return n


# ==================== T-267i238：看板 ⇄ 小组（架构）绑定 / 跨组协同 ====================
# 用户口径（2026-12-08）：
#   · 每个看板只能绑定**一个**小组；已被绑定的小组看板不再出现在其他组的候选里（后端再兜底校验）。
#   · 看板负责人 = 绑定小组的组长（自动派生，看板编辑不再提供负责人选择框）。
#   · 看板参与人只能从绑定小组的组员中选择；跨组协同人员从本部门其他人员中邀请，
#     被邀请人 + 其组长**都同意**后生效（效果同看板参与人）。
#   · 解绑小组 → 清空负责人/参与人/跨组协同（日志与历史事项人员不动）。

def _board_group_node(bid: str):
    """看板当前绑定的小组节点（唯一；返回 {id,name,wg_id} 或 None）。"""
    if not bid:
        return None
    wg = [r['id'] for r in dbq("SELECT id, boards FROM workgroups WHERE IFNULL(boards,'')<>'' AND boards<>'*'")
          if bid in [x.strip() for x in (r['boards'] or '').split(',') if x.strip()]]
    if not wg:
        return None
    marks = ','.join('?' * len(wg))
    rows = dbq(f"""SELECT id, name, wg_id, node_type FROM org_nodes
                   WHERE wg_id IN ({marks}) AND node_type IN ('group','special') AND IFNULL(deleted,0)=0
                   ORDER BY id""", tuple(wg))
    return dict(rows[0]) if rows else None


def _board_group_leader(node_id):
    """小组组长（任命 group_leader；唯一槽位）。"""
    if not node_id:
        return None
    return _wk_appt_on(int(node_id), 'group_leader')


def _board_group_members(node_id):
    """小组组员（任命 member ∪ 成员表绑定该组的人员）→ {account: name}。"""
    out = {}
    if not node_id:
        return out
    for r in dbq("""SELECT m.account AS account, m.name AS name FROM org_appointments a
                    JOIN team_members m ON m.id=a.member_id
                    WHERE a.node_id=? AND a.role_key='member'""", (int(node_id),)):
        if r['account']:
            out[r['account']] = r['name'] or r['account']
    node = _org_node(int(node_id))
    if node:
        try:
            for r in _wk_bound_accounts([node['name']]):
                out.setdefault(r['account'], r['name'] or r['account'])
        except Exception:
            pass
    return out


def _board_binding_other(bid: str, wg_id: int):
    """该看板是否已被**其他**小组绑定（返回 {id,name} 或 None）。"""
    for r in dbq("SELECT id, name, boards FROM workgroups WHERE IFNULL(boards,'')<>'' AND boards<>'*'"):
        if int(r['id']) == int(wg_id or 0):
            continue
        if bid in [x.strip() for x in (r['boards'] or '').split(',') if x.strip()]:
            return {'id': r['id'], 'name': r['name']}
    return None


def _sync_board_owner(bid: str):
    """看板负责人 = 绑定小组组长（无绑定/无组长 → 空）；负责人自动从参与人除名。"""
    g = _board_group_node(bid)
    leader = _board_group_leader(g['id']) if g else None
    owner = (leader['account'] if leader else '') or ''
    row = dbq('SELECT participants FROM boards WHERE board_id=?', (bid,))
    parts = ((row[0]['participants'] if row else '') or '')
    owner, parts = _excl_owner_pair(owner, parts, ',')
    dbe('UPDATE boards SET owner=?, participants=? WHERE board_id=?', (owner, parts, bid))
    return owner


def _clear_board_people(bid: str):
    """解绑小组 → 清空负责人 / 参与人 / 跨组协同，邀请全部失效（历史日志与事项人员不动）。

    T-267i244-ter（用户 2026-12-09）：解绑后**已通过**的协同也要失效（revoked）——
    否则重新绑定后，邀请接口会把「历史已通过」当成「已加入协同」直接跳过，人既不在协同名单里、
    也邀请不进来（表现为「已加入协同却没显示」）。重新绑定后必须重新邀请。
    """
    dbe("UPDATE boards SET owner='', participants='', collab_accounts='' WHERE board_id=?", (bid,))
    dbe("""UPDATE board_collab_invites SET
                  status_invitee=CASE WHEN status_invitee='approved' THEN 'revoked' ELSE 'cancelled' END,
                  status_leader=CASE WHEN status_leader='approved' THEN 'revoked' ELSE 'cancelled' END,
                  updated_at=?
            WHERE board_id=?
              AND (status_invitee IN ('pending','approved') OR status_leader IN ('pending','approved'))""",
        (_wk_now(), bid))


def _board_collab_accounts(bid: str):
    # T-267i281（用户 2026-12-10）：协同人**实时**——以双方都已同意的邀请记录为准，
    #   撤销/反悔后立刻不再返回；只有历史无邀请记录时才回退 boards.collab_accounts。
    rows = dbq('SELECT invitee, status_invitee, status_leader FROM board_collab_invites WHERE board_id=?', (bid,))
    if rows:
        return sorted({(r['invitee'] or '').strip() for r in rows
                       if (r['invitee'] or '').strip()
                       and r['status_invitee'] == 'approved' and r['status_leader'] == 'approved'})
    row = dbq('SELECT collab_accounts FROM boards WHERE board_id=?', (bid,))
    return [x.strip() for x in ((row[0]['collab_accounts'] if row else '') or '').split(',') if x.strip()]


def _binding_conflicts(bids, wg_id):
    """候选看板里已被**其他小组**绑定的 → [(bid, 组名)]（T-267i238 唯一绑定约束）。"""
    out = []
    for bid in bids or []:
        o = _board_binding_other(bid, wg_id)
        if o:
            out.append((bid, o['name']))
    return out


def _apply_binding_side_effects(wg_id, old_boards, new_boards):
    """绑定变更后的联动：解绑 → 清人员；绑定 → 负责人=该组组长。"""
    old = {x.strip() for x in str(old_boards or '').split(',') if x.strip() and x.strip() != '*'}
    new = {x.strip() for x in str(new_boards or '').split(',') if x.strip() and x.strip() != '*'}
    for bid in old - new:
        if not _board_group_node(bid):      # 已无任何小组绑定 → 解绑清理
            _clear_board_people(bid)
    for bid in new:
        _sync_board_owner(bid)


def _sync_boards_owner_for_node(node_id):
    """组长任命变更 → 同步该小组绑定看板的负责人（T-267i238）。"""
    node = _org_node(int(node_id or 0))
    if not node or not node.get('wg_id'):
        return
    wg = dbq('SELECT boards FROM workgroups WHERE id=?', (node['wg_id'],))
    for bid in [x.strip() for x in ((wg[0]['boards'] if wg else '') or '').split(',')]:
        if bid and bid != '*':
            _sync_board_owner(bid)


def _board_collab_leader_account(invitee: str):
    """被邀请人所在常规小组的组长（用于协同邀请的第二审批人）。"""
    rows = dbq("""SELECT a.node_id AS node_id FROM org_appointments a
                  JOIN team_members m ON m.id=a.member_id
                  WHERE m.account=? AND a.role_key='member'
                  ORDER BY a.id""", (invitee,))
    for r in rows:
        e = _board_group_leader(r['node_id'])
        if e and e['account'] != invitee:
            return e
    return None


def _orphan_ctx():
    """一次性取出「挂靠关系」计算所需数据（节点/看板/绑定）。

    2026-12-04 T-267i147：已删除架构页需要判断「看板是否只挂靠在已删节点上」，
    节点 25 / 看板 24 规模很小，一次性取全量比逐条查快得多。
    """
    alive = {r['id'] for r in dbq('SELECT id FROM org_nodes WHERE IFNULL(deleted,0)=0')}
    cfg = [dict(r) for r in dbq('SELECT board_id, dept_node_id, collab_depts FROM board_config')]
    node_wg = {r['id']: (r['wg_id'] or 0) for r in dbq('SELECT id, wg_id FROM org_nodes')}
    wg = {r['id']: (r['boards'] or '') for r in dbq('SELECT id, boards FROM workgroups')}
    return alive, cfg, node_wg, wg


def _board_alive_links(bid: str, alive, cfg, node_wg, wg) -> set:
    """看板仍被哪些**存活节点绑定**（只看 workgroups.boards「节点绑定」这一条路径）。

    T-267i147-bis（2026-12-04 用户澄清口径）：判定「是否同时挂靠在其他架构下」
    **以节点绑定为准，不看归属部门** —— 归属部门只是看板挂在哪个部门下，
    而节点绑定才是「这个架构在用哪些看板」。
    例：统筹绑定了「综合工作事项 / 海南工作专项」，两者归属核算部（存活），
    但它们并没有绑定到别的架构 → 删除统筹后仍应在【已删除架构】页可见可编辑。
    """
    links = set()
    for nid in alive:
        w = node_wg.get(nid) or 0
        if not w:
            continue
        if bid in [y.strip() for y in (wg.get(w) or '').split(',') if y.strip()]:
            links.add(nid)
    return links


def _node_linked_boards(nid: int, alive, cfg, node_wg, wg) -> list:
    """某（已删）节点下应展示的看板：挂靠它、且**没有**存活挂靠的。

    用户口径（2026-12-04）：若看板同时挂靠在其他架构下（任一存活节点），
    则该看板仍在原架构正常访问，**不在已删除架构页体现**。
    """
    cand = set()
    for r in cfg:
        if r['dept_node_id'] == nid:
            cand.add(r['board_id'])
        for x in (r['collab_depts'] or '').split(','):
            x = x.strip()
            if x.isdigit() and int(x) == nid:
                cand.add(r['board_id'])
    w = node_wg.get(nid) or 0
    if w:
        cand |= {y.strip() for y in (wg.get(w) or '').split(',') if y.strip()}
    return sorted(b for b in cand if not _board_alive_links(b, alive, cfg, node_wg, wg))


def _is_orphan_board(bid: str) -> bool:
    """看板是否属于【已删除架构】页管辖（出现在任一已删节点的关联看板里）。

    用于豁免封存态对编辑的限制（用户：该页内不再按封存/启用判断操作）。
    """
    alive, cfg, node_wg, wg = _orphan_ctx()
    deleted = [r['id'] for r in dbq('SELECT id FROM org_nodes WHERE IFNULL(deleted,0)=1')]
    for nid in deleted:
        if bid in _node_linked_boards(nid, alive, cfg, node_wg, wg):
            return True
    return False


def _ensure_board_not_archived(board_id: str):
    """#205ad-bis-2（用户需求）：封存看板的**配置编辑一并锁定** ——
    配置保存（PUT board-config）与负责人/参与人变更（PUT boards/{bid}/acl）
    在封存状态下一律 403，启用后才能再编辑。管理员同样受限（封存=冻结编辑）。"""
    row = dbq('SELECT archived FROM boards WHERE board_id=?', (board_id,))
    if row and (row[0]['archived'] or 0) == 1:
        # T-267i148（2026-12-04 用户口径）：【已删除架构】页**不再涉及看板的编辑与管理**，
        # 封存看板统一回【看板管理】由部门长启用 → 恢复原本的「封存即冻结编辑」语义。
        raise HTTPException(403, '看板已封存，启用后才能编辑配置')


_SYN_CTX = __import__('contextvars').ContextVar('syn_grant_ctx', default=None)
# T-229 综合看板可见权授予上下文：请求带 syn_depts 参数时由中间件计算并暂存，
# user_allowed 在返回前应用（boards ∪ 授予看板；授予看板的板块列限制解除）——
# 覆盖卡片列表/详情/评论/子事项等全部经 user_allowed 的读路径（可见即可评论）。


def user_allowed(username: str, arch_only: bool = False, include_archived: bool = False):
    boards, columns = _user_allowed_impl(username, arch_only, include_archived)
    # arch_only（@ 候选池等口径）不应用综合授予 —— 成员可见权扩展不改变 @ 池
    if arch_only:
        return boards, columns
    # T-267i295（用户 2026-12-10）：【文书版面】授予 —— 与综合看板授予同层，
    #   **并集叠加**（绝不覆盖/收窄原有权限），可见即可评论（评论走同一 user_allowed）。
    _g_now = _SYN_CTX.get()
    _in_syn = bool(_g_now and _g_now.get('username') == username)
    try:
        # 文书本人只有在综合看板请求上下文里才拿到全量（收束到综合看板）
        _cv_nodes = _clerk_view_grant_nodes(username, include_self=_in_syn)
    except Exception:
        _cv_nodes = set()
    if _cv_nodes:
        _cvb = set()
        for _n in _cv_nodes:
            try:
                _cvb |= _clerk_view_scope_boards(_n)
            except Exception:
                pass
        if _cvb:
            if boards is not None:
                boards = set(boards) | _cvb
            if columns is not None:
                for _b in _cvb:
                    columns.pop(_b, None)      # 授予看板 → 全部板块放开
    g = _SYN_CTX.get()
    if not g or g.get('username') != username:
        return boards, columns
    gb, gc = g.get('boards') or set(), g.get('cols') or {}
    if not gb and not gc:
        return boards, columns
    if boards is not None:
        boards = set(boards) | gb
    if columns is not None:
        for b, cols in gc.items():
            if cols is None:
                columns.pop(b, None)          # 空白名单架构 → 该看板全部板块放开
            else:
                cur = columns.get(b)
                columns[b] = (cur | cols) if cur is not None else cols
    return boards, columns


def _user_allowed_impl(username: str, arch_only: bool = False, include_archived: bool = False):
    """返回 (boards, columns)：
    boards=None=全部看板，否则 set(board_id)（普通用户**永远**是显式集合）
    columns=None=全部板块，否则 dict {board_id: set(column_id)}（缺省=该看板全部板块）

    判定流程：
      ⓪ 超级管理员 / 管理员（is_admin：内置 admin 账号 + role='admin'，如 dsy）
         → 直接返回 (None, None)，拥有当前及未来新增的全部权限，
         **不受架构权限过滤限制**（2026-11-06 用户确认：管理员权限独立于架构外）；
         ⚠️ arch_only=True 时**跳过本捷径**（2026-11-06 #77 用户确认：「不能因为是
         管理员就谁都能 @ 到」——评论 @ 候选池等场景只算架构内可见路径，
         管理员只有同时具备架构内身份（看板负责人/参与人/架构负责人/组员等）
         才进入候选；
      ① 架构授权集（fail-closed）—— 由 _arch_scope_boards() 汇总三层：
         · 归属部门层：挂靠部门拥有的看板（board_config.dept_node_id 派生）
         · 负责范围层：负责人额外拥有其负责范围（节点+后代）绑定的看板
         · 工作组绑定层：显式白名单收窄
         无任何架构归属的成员 → 只能看公共看板（未归属部门 / 归属中心）；
      ② 账号级白名单（users.allowed_boards）与①取交集 —— '*' 表示不额外收窄；
      ③ 板块级白名单（users.allowed_columns）在可见看板内继续收窄板块；
      ④ 负责人（owner）**不参与可见性判定**（2026-11-02 语义修订）——
         负责人 = 看板 / 板块的**管理权**（可改基本信息），不是可见性开关。
         谁能看见看板，完全由 ①~③ 决定；参与人（participants）机制已下线。

    【修复】此前普通用户的 boards 为 None（=全部）当且仅当「账号 allowed_boards='*'
    且架构层未收窄」，而架构层在「成员无归属」时返回 None（不收窄）→ 未接入架构的
    普通账号能看到**全部**看板与板块。现改为架构层永远返回显式集合（fail-closed）。
    """
    u = get_user(username)
    if not u:
        return set(), {}
    # ⓪ 超管/管理员豁免（2026-11-06 用户确认口径）：管理员权限**独立于架构外**
    #    ——role=admin（如 dsy）与内置 admin 一样全量可见；唯一例外是
    #    arch_only=True（评论 @ 候选池等「把可见者当关系人」的场景，
    #    「不能因为是管理员就谁都能 @ 到」）。
    #    超级管理员 vs 管理员的区分见 is_admin docstring（仅 admin 账号受
    #    不可删/改密/改角色保护），可见性行为两者一致。
    if is_admin(username) and not arch_only:
        # #205ad：管理员普通视图同样不展示封存看板（仅看板管理页可见）；
        # 无封存看板时保持 (None, None) 语义（未来新增看板自动可见）不受影响。
        # ⚠️ cols 必须返回 None（=可见看板的全部板块）—— 返回 {} 会被板块过滤
        # 判成「无任何可见板块」把全部卡剔光（verify 冒烟翻车实录）
        if not include_archived:
            arch = _archived_board_ids()
            if arch:
                allb = {r['board_id'] for r in dbq('SELECT board_id FROM boards')}
                return allb - arch, None
        return None, None
    # ① 架构授权集
    dept_boards = _dept_stage_boards(username)
    boards = _arch_scope_boards(username, dept_boards)
    # ①' 协作部门授权（T-013d）：协作部门负责人 → 该看板可见（纯可见，名单不显示）
    collab = _collab_dept_boards(username)
    boards |= collab
    # ② 账号级看板白名单（与架构授权集取交集）
    raw_b = u.get('allowed_boards') or '*'
    if raw_b != '*':
        boards &= set(x for x in raw_b.split(',') if x)
    # ③ 账号级板块白名单（JSON: {board_id: [column_id]}）
    raw_c = u.get('allowed_columns') or '*'
    if raw_c == '*':
        cols = None
    else:
        try:
            cols = {k: set(v) for k, v in json.loads(raw_c).items() if v} or None
        except Exception:
            cols = None
    # ④ 负责人层（2026-11-02 语义修订）：**不再收窄看板可见性**。
    #    负责人 = 管理权（可改看板 / 板块基本信息），看板可见性完全由 ①~③ 决定。
    #    旧实现里 ACL 层会把「配了 owner/参与人」的看板对其他人藏起来，
    #    与【架构管理】的绑定规则互相打架 —— 现已移除该层。
    # ⑤ 板块级可见性收紧（2026-11-12 用户确认「严格全量执行」；#113 身份清单收敛）：
    #    可见板块 = 板块负责人 / 板块参与人
    #             ∪ 上级看板负责人（boards.owner 命中）
    #             ∪ 架构负责人岗位任命（组长/部门长/中心负责人/总经理）负责范围
    #               覆盖该看板 —— 与 perm.py effective_level 的架构层映射一致
    #    ⚠️ #113 身份清单严格化（用户确认「不做任何放宽或特例」）：**看板参与人 /
    #       协作部门负责人不再自动全量可见板块** —— 他们不在板块可见身份清单内，
    #       降级为按板块身份（板块负责人/参与人）过滤；看板壳仍在（看板层可见性
    #       由 ①~③ 决定，本层不动），无板块身份的看板呈现为空壳。
    #    收口在单一出处：看板列 / 事项列表 / 导出 / 统计 / 事项详情全部经
    #    user_allowed 的 (boards, columns) 二元组过滤，本层改动自动全链路生效。
    if boards:
        # 看板级明确授权名单命中 → 该看板**全部板块**可见：仅「看板负责人」
        #（#113：看板参与人/协作部门负责人移出全量可见名单）
        mgr = {r['board_id'] for r in dbq('SELECT board_id FROM boards')
               if board_owner(r['board_id']) == username}
        mgr |= _leader_scope_boards(username)          # 架构负责人及以上（岗位任命）
        vis = {}                                       # 非管理看板：命中 ACL 的板块
        for r in dbq('SELECT board_id, column_id, owner, participants FROM board_columns'):
            b = r['board_id']
            if b not in boards or b in mgr:
                continue
            accs = {x.strip() for x in (r['participants'] or '').replace(';', ',').split(',') if x.strip()}
            if (r['owner'] or '').strip() == username or username in accs:
                vis.setdefault(b, set()).add(r['column_id'])
        if cols is None:
            cols = {}
        # 对每个可见看板给出**显式**集合（缺省键=全部板块的旧语义只保留给
        # 管理看板；非管理看板一律显式列举，未命中 = 空集 = 不可见）
        for b in boards:
            if b in mgr:
                continue
            if b in cols:                    # ③ 账号级板块白名单 → 取交集
                cols[b] = cols[b] & vis.get(b, set())
            else:
                cols[b] = vis.get(b, set())
    # #205ad：封存看板对普通视图隐藏（看板管理页经 include_archived=True 保留）
    if not include_archived:
        arch = _archived_board_ids()
        if arch:
            boards -= arch
            if cols is not None:
                cols = {k: v for k, v in cols.items() if k not in arch}
    return boards, cols


def can_edit(username: str) -> bool:
    return user_role(username) in ('editor', 'admin') or username == SUPER_ADMIN


def is_admin(username: str) -> bool:
    """管理员判定：角色为 admin 即管理员（内置 admin 账号恒为管理员）。

    ★ 两级称谓（2026-11-06 用户确认「超级管理员有且仅有 admin」）：
      - 超级管理员 = 仅 SUPER_ADMIN（内置 admin 账号）——唯一受「不可删 /
        改密码 / 改角色 / 换绑」保护的账号；
      - 管理员（role='admin'，如 dsy）= 普通管理账号。
      两者**权限行为一致**：全量可见 + 豁免架构过滤（用户确认：管理员权限
      独立于架构外）；唯一例外是 user_allowed(arch_only=True) 的场景
      （评论 @ 候选池——「不能因为是管理员就谁都能 @ 到」）。
      判定口径必须全局唯一 —— 此前 user_allowed 用「账号名 == 'admin'」、
      require_admin 用「角色 == 'admin'」，两套口径不一致，导致 role=admin 的
      账号（如 dsy）被架构层过滤，却又能调全部管理接口。
    """
    if username == SUPER_ADMIN:
        return True
    return user_role(username) == 'admin'


# 板块级写权限：**不再对特定板块开特例**。
# 写操作的准入统一由「账号角色（admin/editor/viewer）+ 板块归属 + 板块可见性」判定，
# 详见 user_allowed() 与各写接口里的 check_board_access / check_column_access。

def check_board_access(board_id: str, username: str):
    """写操作的看板准入校验（所有涉及 board_id 的写接口都要过这一关）。

    ① 看板对该用户**不可见** → 拒绝（【架构管理】的归属 + 工作组绑定决定可见范围）；
    ② 可见但角色无编辑权（viewer） → 拒绝。

    此前这条职责由「成本看板仅管理员」特例顺带兜底，特例移除后必须补上，
    否则看不见看板的人仍能直接调 API 改写该看板的卡片。
    """
    if not board_id:
        return
    boards, _cols = user_allowed(username)
    if boards is not None and board_id not in boards:
        raise HTTPException(403, '无权访问该看板')
    if not can_edit(username):
        raise HTTPException(403, '无编辑权限，请联系管理员')


def check_column_access(board_id: str, column_id: str, username: str):
    """板块级写准入校验：账号被限定了某看板的板块白名单时，
    不得把事项写入**不可见**的板块（板块权限 = 可见性约束）。"""
    if not (board_id and column_id):
        return
    if is_admin(username):
        return
    _boards, columns = user_allowed(username)
    if columns is None:
        return
    allowed = columns.get(board_id)
    if allowed is not None and column_id not in allowed:
        raise HTTPException(403, '无权操作该板块')


def check_card_access(card_id: str, username: str, need_edit: bool = False):
    """按卡片定位其看板，校验当前用户对该看板的可见性（读接口用）。

    读接口此前只有 require_auth，可见性完全依赖前端隐藏 → 直接调 API
    仍能读到不可见看板的卡片 / 评论 / 子事项（越权读）。这里统一兜住。
    """
    row = dbq('SELECT board_id, column_id, parent_id FROM cards WHERE card_id=? AND deleted=0', (card_id,))
    if not row:
        raise HTTPException(404, '事项不存在')
    boards, columns = user_allowed(username)
    bid = row[0]['board_id']
    # T-267i333：子事项 column_id 为空（板块挂在父事项上）→ 回溯父事项取板块，
    #   否则板块负责人连自己板块下的子事项都「无权访问」。
    _col_id = row[0]['column_id'] or ''
    _pid = row[0]['parent_id'] or ''
    _g = 0
    while not _col_id and _pid and _g < 3:
        _g += 1
        _pr = dbq('SELECT column_id, parent_id FROM cards WHERE card_id=? AND deleted=0', (_pid,))
        if not _pr:
            break
        _col_id = _pr[0]['column_id'] or ''
        _pid = _pr[0]['parent_id'] or ''
    if boards is not None and bid not in boards:
        raise HTTPException(403, '无权访问该看板')
    # 板块级可见性（2026-11-12 ⑤层）：事项所在板块对用户不可见 → 越权读，拒绝
    # （此前只查看板层，板块收紧后直接调 API 仍能读到不可见板块的详情/评论/子事项）
    if columns is not None:
        cols = columns.get(bid)
        if cols is not None and _col_id not in cols:
            raise HTTPException(403, '无权访问该板块的事项')
    if need_edit and not can_edit(username):
        raise HTTPException(403, '无编辑权限，请联系管理员')
    return dict(row[0])

async def require_auth(authorization: str = Header(None)):
    if not authorization or not authorization.startswith('Bearer '):
        raise HTTPException(401, '未登录')
    username = verify_token(authorization[7:])
    if not username:
        raise HTTPException(401, '登录已过期，请重新登录')
    return username

def require_editor(username: str = Depends(require_auth)):
    if not can_edit(username):
        raise HTTPException(403, '无编辑权限，请联系管理员')
    return username

def require_admin(username: str = Depends(require_auth)):
    if not is_admin(username):
        raise HTTPException(403, '需要管理员权限')
    return username


def require_super(username: str = Depends(require_auth)):
    """超级管理员（仅内置 admin 账号，不含 role='admin' 的普通管理员）。

    2026-11-17 #143：数据导入（xlsx）收缩至超级管理员——导入是唯一能
    批量灌入外部数据的写通道，权限与 /api/import（JSON 覆盖式恢复）看齐。
    """
    if username != SUPER_ADMIN:
        raise HTTPException(403, '仅超级管理员可执行导入')
    return username


def require_writer(username: str = Depends(require_auth)):
    """写操作的**粗闸门**：只要求「已登录」。

    ⚠️ **分级权限模型（2026-11-02）**：写权限的最终裁决权在 `perm_check()`，
    这里**不再**用 `viewer/editor` 粗粒度角色拦截 ——
    否则「参与人」「板块负责人」这类**细粒度身份**会在到达内核之前就被挡掉。

    理由：旧模型只有三档粗角色（viewer/editor/admin），新模型有六级细角色
    （参与人 / 事项负责人 / 板块负责人 / 看板负责人 / 架构负责人 / 管理员）。
    粗闸门与细角色并存时，**以细角色为准** —— 有身份的人放行，没身份的人由内核拒绝。

    ⚠️ `can_edit()` 仍保留给「非分级」的老接口（如资料页、公告）使用。
    """
    return username

# ---------------- 审计日志 ----------------
def client_ip(request: Request) -> str:
    # request 可能为 None（内部调用 / 测试直调函数时）→ 兜底返回空串，
    # 否则访问 request.headers 会抛 AttributeError，导致整个写接口 500
    if request is None:
        return ''
    fwd = request.headers.get('x-forwarded-for')
    if fwd:
        return fwd.split(',')[0].strip()
    return request.client.host if request.client else ''

def _login_attempt(username: str):
    """取某账号的登录失败状态；无记录返回默认（0 次、未锁定）。"""
    rows = dbq('SELECT * FROM login_attempts WHERE username=?', (username,))
    if not rows:
        return {'username': username, 'fail_count': 0, 'last_fail_ts': 0.0,
                'locked': 0, 'last_ip': ''}
    return dict(rows[0])

def _login_lock_state(username: str):
    """返回 (是否禁止登录, 剩余秒数, 提示文案)。

    规则：
      · 永久锁定（fail_count >= 10）→ 一直禁止，需 admin 重置
      · 失败 >= 5 次 → 冷却 180 秒，从最后一次失败起算
      · 其余 → 允许
    """
    st = _login_attempt(username)
    cnt = int(st.get('fail_count') or 0)
    if int(st.get('locked') or 0) or cnt >= LOGIN_LOCK_THRESHOLD:
        return True, 0, '密码错误次数过多，账号已锁定，请联系管理员重置密码'
    if cnt >= LOGIN_FAIL_THRESHOLD:
        last = float(st.get('last_fail_ts') or 0)
        elapsed = time.time() - last
        left = int(LOGIN_COOLDOWN - elapsed)
        if left > 0:
            return True, left, f'密码错误次数过多，请 {left} 秒后再试'
    return False, 0, ''

def _login_record_fail(username: str, ip: str):
    """记录一次登录失败，返回新的失败次数。"""
    st = _login_attempt(username)
    cnt = int(st.get('fail_count') or 0) + 1
    locked = 1 if cnt >= LOGIN_LOCK_THRESHOLD else int(st.get('locked') or 0)
    dbe("""INSERT INTO login_attempts (username, fail_count, last_fail_ts, locked, last_ip, updated_at)
             VALUES (?,?,?,?,?,datetime('now','localtime'))
             ON CONFLICT(username) DO UPDATE SET
               fail_count=excluded.fail_count, last_fail_ts=excluded.last_fail_ts,
               locked=excluded.locked, last_ip=excluded.last_ip,
               updated_at=excluded.updated_at""",
        (username, cnt, time.time(), locked, ip or ''))
    return cnt

def _login_record_success(username: str):
    """登录成功 → 清零失败计数（但不清除永久锁定）。"""
    dbe('DELETE FROM login_attempts WHERE username=?', (username,))

def audit_log(username: str, ip: str, action: str, target: str = '', detail: str = '', result: str = 'success'):
    """写审计日志（不抛异常，避免影响主流程）"""
    try:
        dbe('INSERT INTO audit_logs (username, ip, action, target, detail, result) VALUES (?,?,?,?,?,?)',
            (username or '', ip or '', action, (target or '')[:200], (detail or '')[:1000], result))
    except Exception:
        pass

def perm_pass(row: dict, boards, columns) -> bool:
    """两级权限过滤：row 可见？boards=None 或 row.board_id 在其中；columns 再细分板块"""
    if boards is not None and row['board_id'] not in boards:
        return False
    if columns is not None:
        cols = columns.get(row['board_id'])
        if cols is not None and row['column_id'] not in cols:
            return False
    return True

def filter_rows(rows, boards, columns):
    """按看板/板块可见性过滤。T-267i334（用户 2026-12-11「子事项创建完后什么都没有」）：
    子事项落库时 column_id 为空（板块挂在父事项上，历史 356/358 如此）→
    过滤前先在**本批数据内**用父事项的 column_id 补齐，否则板块收紧后子事项整片不可见
    （列表看不到、展开树为空、sub_count 也算成 0 → 连箭头都不出现）。"""
    _rows = [dict(r) for r in rows]
    if columns is not None:
        _by = {r.get('card_id'): r for r in _rows}
        for r in _rows:
            if r.get('parent_id') and not r.get('column_id'):
                p = _by.get(r['parent_id'])
                if p and p.get('column_id'):
                    r['column_id'] = p['column_id']
    return [r for r in _rows if perm_pass(r, boards, columns)]

# ---------------- 板块（看板内的分组，如「成本组（第1周）」）----------------
# 板块此前只隐含在 cards.column_name 中，没有独立记录，导致「创建日期 / 性质 /
# 置顶」无处存放。board_columns 表承载这些元信息。
# 业务主键 col_key = board_id + '::' + column_name：
#   column_id 在同一看板内唯一，但历史数据存在 column_id 为空的分组，
#   用组合键更稳妥，也不会因 column_id 缺失而无法定位板块。
COLUMN_NATURES = {'日常', '专项'}
# 板块「完成情况」取值（2026-11-04 需求3）——与事项 status 同一套语义
# open=未完成 / progressing=进行中 / done=已完成
COLUMN_COMPLETIONS = ('notstarted', 'progressing', 'done', 'open')   # #205o 追加「未开始」（用户口径排序）
# 板块「类别」取值（T-209 2026-11-24 用户需求）：必选维度，默认「年度重点工作」。
# 前端下拉与后端校验共用本枚举（前端另有本地副本 CAT_OPTS，含顺序）。
COLUMN_CATEGORIES = ('年度重点工作', '业财融合工作', '财务数智化工作', '其他重点工作', '文化及团队建设')
COLUMN_CATEGORY_DEFAULT = '年度重点工作'

# ── 维度配置（T-267i395 2026-12-14 用户需求）────────────────────────────────
# 【更多 → 维度配置】维护各界面维度的可选项（当前开放「板块」的 类别 / 性质）。
# 规则：
#   · 增加：向字典追加选项；
#   · 隐藏：只在**筛选**与**新建/编辑下拉**中隐藏，已写入数据原样保留；
#   · 删除：从字典永久移除，同样**不改写**已写入数据；
#   · 修改：改名分「后续迭代」（只改字典，历史数据保持旧名）与
#           「全盘迭代」（同步刷历史数据）——后者与删除一样**仅管理员**可执行。
DIM_SCOPES = ('board', 'column', 'card')
DIM_SCOPE_NAMES = {'board': '看板', 'column': '板块', 'card': '事项'}
# 已开放的维度：当前仅板块的 类别(category) / 性质(nature)，看板与事项为空（界面显示暂未开放）
DIM_KEYS = {'board': {}, 'column': {'category': '类别', 'nature': '性质'}, 'card': {}}
DIM_SEED = {'column': {'category': list(COLUMN_CATEGORIES), 'nature': ['日常', '专项']}}
_DIM_READY = False


def _dim_code_prefix(scope, dim_key):
    """维度业务编号前缀：C-CAT / C-NAT / B-… / I-…（C=板块、B=看板、I=事项）。"""
    s = {'board': 'B', 'column': 'C', 'card': 'I'}.get(scope, 'X')
    k = {'category': 'CAT', 'nature': 'NAT'}.get(dim_key, (dim_key or 'DIM')[:3].upper())
    return '%s-%s' % (s, k)


def _next_dim_code(scope, dim_key):
    """生成下一个维度编号（如 C-CAT-06）——**维度本身的唯一标识**，改名不改变。"""
    pre = _dim_code_prefix(scope, dim_key) + '-'
    mx = 0
    for r in dbq('SELECT dim_code FROM dim_options WHERE dim_code LIKE ?', (pre + '%',)):
        try:
            mx = max(mx, int(str(r['dim_code'])[len(pre):]))
        except Exception:
            pass
    return '%s%02d' % (pre, mx + 1)


def _ensure_dim_table():
    """建表 + 首次播种 + 维度编号回填（幂等；进程内只做一次）。"""
    global _DIM_READY
    if _DIM_READY:
        return
    dbe('''CREATE TABLE IF NOT EXISTS dim_options (
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             scope TEXT NOT NULL,
             dim_key TEXT NOT NULL,
             value TEXT NOT NULL,
             hidden INTEGER DEFAULT 0,
             sort INTEGER DEFAULT 0,
             created_at TEXT DEFAULT '',
             created_by TEXT DEFAULT '')''')
    dbe('CREATE UNIQUE INDEX IF NOT EXISTS ux_dim_opt ON dim_options(scope, dim_key, value)')
    now = time.strftime('%Y-%m-%d %H:%M:%S')
    if not dbq('SELECT 1 FROM dim_options LIMIT 1'):
        for scope, keys in DIM_SEED.items():
            for key, vals in keys.items():
                for i, v in enumerate(vals):
                    dbe('''INSERT OR IGNORE INTO dim_options
                           (scope, dim_key, value, hidden, sort, created_at, created_by)
                           VALUES (?,?,?,0,?,?,?)''',
                        (scope, key, v, i * 10, now, 'migrate'))
    # 存量数据里出现过的值补进字典（防止历史自定义值在筛选里消失；不改任何业务行）
    for key in ('category', 'nature'):
        q = ("SELECT DISTINCT " + key + " AS v FROM board_columns "
             "WHERE IFNULL(" + key + ", '') <> ''")
        for r in dbq(q):
            if not dbq('SELECT 1 FROM dim_options WHERE scope=? AND dim_key=? AND value=?',
                       ('column', key, r['v'])):
                dbe('''INSERT OR IGNORE INTO dim_options
                       (scope, dim_key, value, hidden, sort, created_at, created_by)
                       VALUES (?,?,?,0,999,?,?)''', ('column', key, r['v'], now, 'migrate'))
    # T-267i398（用户 2026-12-14）：**维度编号** —— 改名不再换身份，唯一性由此字段保证
    if 'dim_code' not in [r[1] for r in dbq('PRAGMA table_info(dim_options)')]:
        dbe("ALTER TABLE dim_options ADD COLUMN dim_code TEXT DEFAULT ''")
    for r in dbq("""SELECT id, scope, dim_key FROM dim_options
                    WHERE IFNULL(dim_code,'')='' ORDER BY scope, dim_key, sort, id"""):
        dbe('UPDATE dim_options SET dim_code=? WHERE id=?',
            (_next_dim_code(r['scope'], r['dim_key']), r['id']))
    dbe('CREATE UNIQUE INDEX IF NOT EXISTS ux_dim_code ON dim_options(dim_code)')
    _DIM_READY = True


def _dim_all(scope, dim_key):
    """该维度的全部选项（含已隐藏）。"""
    _ensure_dim_table()
    return [dict(r) for r in dbq(
        'SELECT id, dim_code, value, hidden, sort FROM dim_options WHERE scope=? AND dim_key=? '
        'ORDER BY sort, id', (scope, dim_key))]


def _dim_values(scope, dim_key, include_hidden=True):
    return [r['value'] for r in _dim_all(scope, dim_key) if include_hidden or not r['hidden']]


def _col_categories():
    """板块类别的合法取值（含隐藏项 —— 已写入数据仍可原样保存）。"""
    return _dim_values('column', 'category') or list(COLUMN_CATEGORIES)


def _col_default_category():
    """新建板块的默认类别 = 字典**第一个可见项**（T-267i398：原名被改名后不能再写死）。"""
    vis = _dim_values('column', 'category', include_hidden=False)
    return vis[0] if vis else COLUMN_CATEGORY_DEFAULT


def _col_natures():
    return _dim_values('column', 'nature') or list(COLUMN_NATURES)


def _col_category_order():
    """类别排序权重（维度配置的顺序 → 周报汇总/分组顺序）。"""
    vals = _col_categories()
    return {v: i for i, v in enumerate(vals)}


def _settle_days(due, ref=None):
    """T-191j 结算：完成日 - 截止日。
    参照日 ref = **完成时间**（T-222：事项已有 completed → 用它算，否则=结算当天）。
    逾期完成=正数 / 提前完成=负数 / 当天准时完成=0；无截止日期或日期非法 → None（未结算）。
    只在状态转入「已完成」时调用一次（含 done 状态下改截止日/完成时间的重算）。"""
    d = (due or '')[:10]
    if not d:
        return None
    r = (ref or '')[:10] or _date.today().isoformat()
    try:
        dd = _date.fromisoformat(d)
        rr = _date.fromisoformat(r)
    except ValueError:
        return None
    return (rr - dd).days


def col_key(board_id, column_name):
    return '%s::%s' % (board_id or '', column_name or '')


def _ts(v):
    """把 'YYYY-MM-DD' 或 'YYYY-MM-DD HH:MM:SS' 归一成可比较的时间戳（越大越新）"""
    s = (v or '').strip()
    if not s:
        return 0.0
    for fmt in ('%Y-%m-%d %H:%M:%S', '%Y-%m-%dT%H:%M:%S', '%Y-%m-%d'):
        try:
            return time.mktime(time.strptime(s[:19] if fmt != '%Y-%m-%d' else s[:10], fmt))
        except ValueError:
            continue
    return 0.0


def ensure_column(board_id, column_name, column_id='', creator='', created_at=''):
    """确保板块元信息存在；不存在则按默认值建一条（幂等）

    先按 (board_id, column_id) 找已登记的板块 —— 命中就直接复用，
    避免同一个板块被登记成两行（col_key 不一致 → 后续改名 / 置顶会对不上）。
    """
    if not (board_id and column_name):
        return None
    if column_id:
        row = dbq('SELECT col_key FROM board_columns WHERE board_id=? AND column_id=? LIMIT 1',
                  (board_id, column_id))
        if row:
            return row[0]['col_key']
    # T-267i143（2026-12-04 修重复板块）：**先按名称直接查**（不看 col_key）。
    # 板块改名后 col_key 仍是旧名（col_key 是稳定业务主键、不随改名迁移），
    # 只用 col_key 判断会认为「不存在」→ 每保存一次就 INSERT 一行重复板块
    # （当日已累积 207 行重复，表现为板块数虚高、统计错乱）。
    _row = dbq('SELECT col_key FROM board_columns WHERE board_id=? AND column_name=? LIMIT 1',
               (board_id, column_name))
    if _row:
        return _row[0]['col_key']
    key = col_key(board_id, column_name)
    if dbq('SELECT col_key FROM board_columns WHERE col_key=?', (key,)):
        return key
    cid = column_id or ('COL' + str(int(time.time() * 1000)))
    ca = created_at or time.strftime('%Y-%m-%d %H:%M:%S')
    # #205t（2026-11-18 修复）：隐式建板块（新建事项带新板块名 / 导入等）也要落
    # #205n 口径的默认完成情况「进行中」—— 原来缺省走表默认 'open'（未完成），
    # 导致新建板块状态显示与状态筛选（进行中）对不上。
    dbe('INSERT OR IGNORE INTO board_columns (col_key, column_id, board_id, column_name, created_at, creator, nature, year, pinned, completion)'
        ' VALUES (?,?,?,?,?,?,?,?,0,?)',
        (key, cid, board_id, column_name, ca, creator or '', '日常', (ca or '')[:4], 'progressing'))
    return key


def visible_columns(username, boards, columns, board_id=None, counts=None, board_ids=None,
                    sealed_mode='hide'):
    """列出当前用户可见的板块元信息（按置顶优先、创建时间降序）

    counts: {col_key: (总数, 已完成数)}，用于板块进度条
    """
    rows = dbq('SELECT * FROM board_columns')
    # T-267i217（用户 2026-12-08）：看板**不再有属性**（专项/日常仅板块层 nature）——
    #   原先这里下发 board_config.attr，前端筛选已改用 board_columns.nature，字段一并移除。
    out = []
    _sealed_mode = (sealed_mode or 'hide')
    for r in rows:
        d = dict(r)
        # T-213/T-267i390：结存板块按**筛选三态**下发 —— hide 排除（原行为）/ only 只要结存 / show 全要
        if d.get('sealed'):
            if _sealed_mode == 'hide':
                continue
        elif _sealed_mode == 'only':
            continue
        if boards is not None and d['board_id'] not in boards:
            continue
        if board_id and d['board_id'] != board_id:
            continue
        if board_ids and d['board_id'] not in board_ids:
            continue
        # 板块级权限：用户被限定在某几个 column_id 时，看板内未授权的板块不展示
        if columns is not None:
            allowed = columns.get(d['board_id'])
            if allowed is not None and d['column_id'] not in allowed:
                continue
        n, dn = (counts or {}).get(d['col_key'], (0, 0))
        d['card_count'] = n
        d['done_count'] = dn
        d['pinned'] = int(d.get('pinned') or 0)
        # T-202 板块编辑锁实时提示：标题后方 🔒 标识（与事项行同款 lock-tag）
        # 锁 key = column:<col_key>（通用编辑锁，板块编辑弹窗认领）
        d['locked_by'] = lock_mgr.who('column:' + d['col_key'])
        d['locked_by_name'] = lock_mgr.who_name('column:' + d['col_key'])
        # 归属约束读取过滤（2026-11-17 用户要求「读取时均被过滤清理」）：
        # 板块 owner/participants 中不属于上级看板 ACL（∩归属部门池）的人员不下发
        try:
            _alw = _column_allowed_accounts(d['board_id'], username)
            if _alw is not None:
                if (d.get('owner') or '') and d['owner'] not in _alw:
                    d['owner'] = ''
                if d.get('participants'):
                    d['participants'] = ','.join(
                        [x.strip() for x in d['participants'].split(',') if x.strip() in _alw])
        except Exception:
            pass
        out.append(d)
    # 排序：置顶优先；置顶项内部与普通项各自按创建时间降序
    out.sort(key=lambda d: (0 if d['pinned'] else 1, -_ts(d.get('created_at')), d['column_name']))
    return out

# ---------------- 卡片查询 ----------------
def card_dict(r) -> dict:
    d = dict(r)
    # T-267i430：库里 owner/cc 存**账号**（锚点），对外展示统一转中文姓名（界面不变）
    for _k in ('owner', 'cc'):
        if _k in d:
            d[_k] = _p_names(d[_k])
    return d

def subtask_stats(card_ids) -> dict:
    """批量统计卡片的子事项完成情况：{card_id: {'done': n, 'total': m}}"""
    if not card_ids:
        return {}
    marks = ','.join('?' * len(card_ids))
    rows = dbq(f'SELECT card_id, done, COUNT(*) n FROM card_subtasks '
               f'WHERE card_id IN ({marks}) GROUP BY card_id, done', list(card_ids))
    out = {}
    for r in rows:
        s = out.setdefault(r['card_id'], {'done': 0, 'total': 0})
        s['total'] += r['n']
        if r['done']:
            s['done'] += r['n']
    return out

# ---------------- 锁管理 ----------------
# 通用编辑锁（2026-11-12）：一个可编辑事项对应一把锁，锁 key = 资源串 ——
#   · 事项：card_id（原样，历史兼容，不加前缀）
#   · 看板：'board:<board_id>'   板块：'column:<col_key>'
#   · 架构节点：'org:<nid>'      成员：'team:<mid>'      账号：'user:<username>'
#   · 通知：'notice:<nid>'       部门主页：'dept:<dept>'
# 同一把 LockManager 承载全部资源（dict 按 key 隔离，天然互不干扰）。
class LockManager:
    def __init__(self):
        self.locks = {}
        self.lock = threading.Lock()

    def acquire(self, key, username, force=False):
        """认领编辑锁。返回 (ok, holder, fresh)：
        · ok=False          → 他人**活跃**持有，holder=持有者账号
        · ok=True, fresh=True  → 本次**新认领**（原无主/已过期/僵尸），写完一次性操作要释放
        · ok=True, fresh=False → 调用方本来就持有（本次仅刷新心跳），保持不释放

        T-267i244-quater（用户 2026-12-09）：他人心跳停止超过 LOCK_TAKEOVER_IDLE（90s）
        视为僵尸锁（关页/断网/进程被杀留下的），允许自动接管 —— 否则看板保存会长时间
        「失效」，只能等 5 分钟超时或重启服务。force=True 为显式接管（前端二次确认后调用）。"""
        with self.lock:
            cur = self.locks.get(key)
            now = time.time()
            if cur and cur['user'] != username and not force:
                idle = now - cur['ts']
                if idle < LOCK_TAKEOVER_IDLE:
                    return False, cur['user'], False
            fresh = not (cur and cur['user'] == username)
            self.locks[key] = {'user': username, 'ts': now}
            return True, username, fresh

    def release(self, key, username):
        with self.lock:
            cur = self.locks.get(key)
            if cur and cur['user'] == username:
                del self.locks[key]
                return True
            return False

    def heartbeat(self, key, username):
        with self.lock:
            cur = self.locks.get(key)
            if cur and cur['user'] == username:
                cur['ts'] = time.time()
                return True
            return False

    def who(self, key):
        """锁持有者**账号**（比较用；返回 None=无锁/已过期）。"""
        cur = self.locks.get(key)
        if cur and time.time() - cur['ts'] < LOCK_TIMEOUT:
            return cur['user']
        return None

    def who_name(self, key):
        """锁持有者**显示名**（姓名优先，空则回退账号；无锁返回 None）。"""
        u = self.who(key)
        return _lock_holder_name(u) if u else None

lock_mgr = LockManager()


def _lock_holder_name(account: str) -> str:
    """锁持有者的显示名：优先成员姓名；管理员账号显示「管理员」（T-267i244-quater，与通知署名同口径）。"""
    if not account:
        return ''
    try:
        return _account_member_name(account)
    except Exception:
        return account


def _lock_oneshot(key, username, what='该事项', action='保存'):
    """一次性写操作的锁护栏（check→acquire，堵住「不开弹窗直接调 API」绕锁的口子）：
    认领成功 → 返回 fresh（True=本次新认领，**调用方写完必须 _lock_release**；
    False=本来就持有，保持锁交给弹窗生命周期）；他人持有 → 409（姓名提示）。"""
    ok, holder, fresh = lock_mgr.acquire(key, username)
    if not ok:
        raise HTTPException(409, f'{what}已被 {_lock_holder_name(holder)} 编辑中，无法{action}')
    return fresh


def _lock_release(key, username):
    """释放编辑锁（仅当自己是持有者才生效；一次性写操作的新认领用完即释放）。"""
    try:
        lock_mgr.release(key, username)
    except Exception:
        pass

# ---------------- WebSocket 广播 ----------------
def _ws_message_boards(msg: dict):
    """取出实时消息涉及的看板 id 集合；定位不到时返回 None（= 不按看板过滤）。"""
    bid = msg.get('board_id')
    if bid:
        return {bid}
    cid = msg.get('card_id')
    if cid and cid != '*':
        row = dbq('SELECT board_id FROM cards WHERE card_id=?', (cid,))
        if row:
            return {row[0]['board_id']}
    return None


class WSManager:
    def __init__(self):
        self.conns = {}      # username -> set[WebSocket]
        self.last_seen = {}  # ws -> 最近一次收到消息的时间（#113 死活判定）

    async def connect(self, ws: WebSocket, username: str):
        await ws.accept()
        self.conns.setdefault(username, set()).add(ws)
        self.last_seen[ws] = time.time()

    def disconnect(self, ws: WebSocket, username: str):
        self.last_seen.pop(ws, None)
        s = self.conns.get(username)
        if s:
            s.discard(ws)
            if not s:
                self.conns.pop(username, None)

    def touch(self, ws: WebSocket):
        """收到任何消息（含心跳 ping）时刷新存活时间（#113）。"""
        self.last_seen[ws] = time.time()

    async def broadcast(self, msg: dict, exclude: str = None):
        """推送给所有在线连接（可选排除某用户）。

        可见性：消息能定位到看板时，只推送给**能看到该看板**的账号 ——
        否则不可见看板的卡片 id 会通过实时通道泄漏给无权用户。
        定位不到看板（如 card_id='*' 的全局刷新信号）时照常广播。
        """
        dead = []
        boards = _ws_message_boards(msg)
        vis_cache = {}
        for username, sockets in list(self.conns.items()):
            if exclude and username == exclude:
                continue
            if boards is not None:
                if username not in vis_cache:
                    vis, _c = user_allowed(username)
                    vis_cache[username] = vis
                vis = vis_cache[username]
                if vis is not None and not (boards & vis):
                    continue
            for ws in list(sockets):
                try:
                    await ws.send_text(json.dumps(msg, ensure_ascii=False))
                except Exception:
                    dead.append((username, ws))
        for username, ws in dead:
            self.disconnect(ws, username)

ws_mgr = WSManager()


@app.on_event('startup')
async def _ws_reaper():
    """死连接收割器（#113）：每 30s 扫描一次，last_seen 超 WS_IDLE_TIMEOUT
    （70s，前端 25s 心跳的 2.8 倍容差）的连接直接从在线表移除——不发任何
    消息（对死 socket 的 send 要等 TCP 超时才失败，且在请求处理器里 send
    探活会与 receive 循环并发冲突误杀活连接，实测教训）。
    断电/强杀等无 TCP FIN 的半开连接因此最多 100s 内从「已在线」判定中消失。
    """
    async def _loop():
        while True:
            await asyncio.sleep(30)
            now = time.time()
            stale = [ws for ws, ts in ws_mgr.last_seen.items() if now - ts > WS_IDLE_TIMEOUT]
            for ws in stale:
                for uname, sockets in list(ws_mgr.conns.items()):
                    if ws in sockets:
                        ws_mgr.disconnect(ws, uname)
                        break
    asyncio.create_task(_loop())


@app.websocket('/ws')
async def ws_endpoint(ws: WebSocket, token: str = None):
    """WebSocket: ?token=xxx 连接后实时收广播"""
    if not token:
        await ws.close(code=4401)
        return
    username = verify_token(token)
    if not username:
        await ws.close(code=4401)
        return
    await ws_mgr.connect(ws, username)
    try:
        while True:
            # 客户端每 25s 发 ping（#113 死活判定依赖此心跳刷新 last_seen）；
            # 死连接（断电/强杀进程等无 TCP FIN 的半开场景）由后台 reaper
            # 按 last_seen 超 WS_IDLE_TIMEOUT 清理——⚠️ 不在此处对连接做
            # 主动 send 探活：与 receive 循环并发 send 会把活连接误杀（实测）。
            data = await ws.receive_text()
            ws_mgr.touch(ws)
            if data == 'ping':
                # T-212 安全闭环（2026-11-24）：会话代数变更（强制下线/重登）后，
                # 存量 WS 不受其影响会一直心跳占位——单点「已在线」判定永不清除。
                # 每次心跳校验 token 仍有效（verify_token 校验 HMAC/exp/active_seq），
                # 失效 → 主动断开并从在线表移除。每 25s 一次开销可忽略。
                if not verify_token(token):
                    try:
                        await ws.close(code=4401)
                    except Exception:
                        pass
                    ws_mgr.disconnect(ws, username)
                    return
                await ws.send_text('pong')
    except WebSocketDisconnect:
        ws_mgr.disconnect(ws, username)
    except Exception:
        ws_mgr.disconnect(ws, username)

# ---------------- API：登录 / 信息 ----------------
class LoginReq(BaseModel):
    username: str
    password: str

@app.post('/api/login')
async def login(req: LoginReq, request: Request):
    ip = client_ip(request)
    st = _login_attempt(req.username)
    cnt = int(st.get('fail_count') or 0)
    # 永久锁定（失败 >= 10 次）：任何密码都不放行，需管理员重置
    if int(st.get('locked') or 0) or cnt >= LOGIN_LOCK_THRESHOLD:
        tip = '密码错误次数过多，账号已锁定，请联系管理员重置密码'
        audit_log(req.username, ip, 'login', '账号登录', f'登录被拒：{tip}', 'denied')
        raise HTTPException(423, tip)

    u = get_user(req.username)
    pwd_ok = bool(u) and verify_pw(req.password, u['password_hash'])

    if pwd_ok:
        # T-013e 离岗拦截：成员已离岗（team_members.status 或账号角色=departed）
        #   → 拒绝登录，文案按用户指定。放在计数清零/单点判定之前 ——
        #   离岗不是「密码错误」，不动失败计数。
        _m = dbq('SELECT status FROM team_members WHERE account=? LIMIT 1', (req.username,))
        if (_m and (_m[0]['status'] or '') == 'departed') or u.get('role') == 'departed':
            audit_log(req.username, ip, 'login', '账号登录', '登录被拒：已不在本岗位', 'denied')
            raise HTTPException(403, '已不在本岗位，如需登入请联系管理员')
        # 密码正确：即使处于冷却期也放行（受限的是「密码错误」，不是「登录」），并清零计数
        _login_record_success(req.username)
        # 单点登录（#113 修订，原 #110「后来者踢先者」）：**先在线者占位，后来者拒绝**。
        # 在线判定 = 该账号当前有存活的 WebSocket 连接（前端 25s 心跳保活；
        # 正常关浏览器/断网时服务端 receive 循环立即 disconnect；异常半开
        # 连接（断电/强杀进程，无 TCP FIN）由后台 reaper 按 last_seen 超 70s
        # 清理——不在 login 里 send 探活：与 receive 循环并发冲突会把活连接
        # 误杀（实测教训）。
        # 解封路径 = 超管【在线用户管理】强制下线（#111），与拒绝文案闭环。
        if ws_mgr.conns.get(req.username):
            audit_log(req.username, ip, 'login', '账号登录',
                      '登录被拒：该账号当前已在线（单点占用）', 'denied')
            raise HTTPException(409, '该账号当前已在线。如非本人操作，请联系超级管理员将该用户强制下线后再试')
        # 会话代数 +1 保留：作废该账号所有旧代数 token（换设备登录后旧设备的
        # 7 天 localStorage token 不残留）；此时该账号无存活 WS，无需 force_logout。
        seq = int(u.get('active_seq') or 0) + 1
        now_str = time.strftime('%Y-%m-%d %H:%M:%S')
        dbe('UPDATE users SET active_seq=?, last_login_at=?, last_login_ip=? WHERE username=?',
            (seq, now_str, ip or '', req.username))
        audit_log(req.username, ip, 'login', '账号登录',
                  f'登录成功（角色：{u["role"]}，会话代数 {seq}，已单点下线其他设备）', 'success')
        return {'token': make_token(req.username, seq), 'username': req.username,
                'role': u['role']}

    # 密码错误：累加失败次数
    cnt = _login_record_fail(req.username, ip)
    if cnt >= LOGIN_LOCK_THRESHOLD:
        detail = (f'登录失败：账号或密码错误（已连续失败 {cnt} 次，'
                   f'账号已锁定，需管理员重置密码）')
        audit_log(req.username, ip, 'login', '账号登录', detail, 'failed')
        raise HTTPException(423, '密码错误次数过多，账号已锁定，请联系管理员重置密码')
    if cnt >= LOGIN_FAIL_THRESHOLD:
        # 进入冷却：本次失败时间重新起算冷却窗口
        detail = (f'登录失败：账号或密码错误（已连续失败 {cnt} 次，'
                   f'请 {LOGIN_COOLDOWN} 秒后再试）')
        audit_log(req.username, ip, 'login', '账号登录', detail, 'failed')
        raise HTTPException(429, f'密码错误次数过多，请 {LOGIN_COOLDOWN} 秒后再试',
                            headers={'Retry-After': str(LOGIN_COOLDOWN)})
    detail = f'登录失败：账号或密码错误（已连续失败 {cnt} 次）'
    audit_log(req.username, ip, 'login', '账号登录', detail, 'failed')
    raise HTTPException(401, '账号或密码错误')


# ---- 全局键值配置（T-013b 登录页通知栏）----
def _get_setting(key: str, default: str = '') -> str:
    try:
        rows = dbq('SELECT value FROM app_settings WHERE key=?', (key,))
        return rows[0]['value'] if rows else default
    except Exception:
        return default

def _set_setting(key: str, value: str) -> None:
    dbe('INSERT INTO app_settings (key, value) VALUES (?,?) '
        'ON CONFLICT(key) DO UPDATE SET value=excluded.value', (key, value))

# ---- 非看板数据状态快照（T-013f）：变更即记录（旧值+新值），支持追踪与回滚 ----
def _record_state(scope: str, entity: str, field: str, old_value, new_value, changed_by: str):
    """状态变更快照：新旧值不同才记一条。old/new 统一转字符串存储。"""
    ov, nv = '' if old_value is None else str(old_value), '' if new_value is None else str(new_value)
    if ov == nv:
        return
    dbe('INSERT INTO state_history (scope, entity, field, old_value, new_value, changed_by)'
        ' VALUES (?,?,?,?,?,?)', (scope, entity, field, ov, nv, changed_by))

def _state_history_rollback(row_id: int, username: str):
    """按快照条目回滚：把 old_value 写回该字段的现值来源，并记录一条回滚快照。"""
    row = dbq('SELECT * FROM state_history WHERE id=?', (row_id,))
    if not row:
        raise HTTPException(404, '快照不存在')
    r = dict(row[0])
    if r['scope'] == 'login_notice':
        _set_setting('login_notice', r['old_value'])
    elif r['scope'] == 'login_pet':
        _set_setting('login_pet', r['old_value'])
    elif r['scope'] == 'profile_status':
        dbe('UPDATE users SET status_text=? WHERE username=?', (r['old_value'], r['entity']))
    else:
        raise HTTPException(400, '该快照类型不支持回滚：%s' % r['scope'])
    _record_state(r['scope'], r['entity'], r['field'], r['new_value'], r['old_value'], username)
    audit_log(username, '-', 'update', '状态快照回滚',
              f'{r["scope"]}/{r["entity"] or "global"} 恢复至 {r["changed_at"]} 的旧值', 'success')
    return r

@app.get('/api/login/notice')
def login_notice():
    """登录页通知栏文案 + 小精灵设置 + 版本号（公开端点，登录前可取）。
    pet：原始配置值（兼容旧格式）；pet_url：服务端解析好的最终图片地址
    （T-0177：固定内置/固定上传图/分区随机——随机在服务端完成，每次拉取换一张）。
    version：登录页卡片底部展示的版本号（#147，超管个人界面配置）。"""
    v = _get_setting('login_pet', '')
    return {'notice': _get_setting('login_notice', ''),
            'pet': v, 'pet_url': _pet_resolved_url(v),
            'version': _get_setting('app_version', '')}


class VersionReq(BaseModel):
    version: str = ''


@app.put('/api/version')
def set_app_version(req: VersionReq, username: str = Depends(require_super)):
    """登录页版本号（#147 2026-11-18）：仅超级管理员可写，全局配置 app_settings.app_version。

    格式 v年.月.日（如 v2026.11.18）；空串 = 清除（登录页不显示）。
    """
    v = (req.version or '').strip()
    if v and not re.match(r'^v\d{4}\.\d{1,2}\.\d{1,2}$', v):
        raise HTTPException(400, '版本号格式应为 v2026.11.18（v + 年.月.日）')
    old = _get_setting('app_version', '')
    _set_setting('app_version', v)
    audit_log(username, client_ip(None), 'version_set', '登录页版本号',
              f'{old or "(空)"} → {v or "(空)"}', 'success')
    return {'ok': True, 'version': v}


@app.get('/api/state-history')
def list_state_history(scope: str = '', limit: int = 100,
                       username: str = Depends(require_admin)):
    """非看板数据的状态快照清单（时间倒序）。scope 可选过滤。"""
    limit = max(1, min(int(limit), 500))
    if scope:
        rows = dbq('SELECT * FROM state_history WHERE scope=? ORDER BY id DESC LIMIT ?',
                   (scope, limit))
    else:
        rows = dbq('SELECT * FROM state_history ORDER BY id DESC LIMIT ?', (limit,))
    return {'items': [dict(r) for r in rows]}

@app.post('/api/state-history/{rid}/rollback')
def rollback_state_history(rid: int, username: str = Depends(require_admin),
                           request: Request = None):
    """按快照回滚：把该条记录的旧值写回（并追加一条回滚快照，可追溯）。"""
    r = _state_history_rollback(rid, username)
    return {'ok': True, 'scope': r['scope'], 'entity': r['entity'],
            'restored_value': r['old_value']}


def require_super(username: str = Depends(require_auth)):
    """超级管理员（仅内置 admin 账号，2026-11-06 两级称谓口径）。

    在线用户管理/强制下线属于「最高权限运维动作」，普通管理账号（role=admin）
    也不放行——误踢他人会话的影响面太大。
    """
    if username != SUPER_ADMIN:
        raise HTTPException(403, '仅超级管理员可操作')
    return username


# ---------------- 用户个人配置持久化（T-0187） ----------------
# 置顶项 / 偏好设置等原散落在浏览器 localStorage（换浏览器/换设备即丢），
# 统一入库 user_prefs：每类配置一个 key（pins=置顶、dept_open=目录展开…），
# value 为 JSON —— 新增偏好只加 key 不改表。快照表支持备份与整包回滚。
_PREF_KEY_RE = re.compile(r'^[a-z_]{1,40}$')
_PREF_VALUE_MAX = 64 * 1024        # 单 key 配置上限 64KB（防止异常膨胀）

@app.get('/api/prefs')
def get_prefs(username: str = Depends(require_auth)):
    """当前用户的全部个人配置。value 解析失败的条目跳过（坏数据不堵接口）。"""
    out = {}
    for r in dbq('SELECT key, value FROM user_prefs WHERE username=?', (username,)):
        try:
            out[r['key']] = json.loads(r['value'])
        except Exception:
            continue
    return {'prefs': out}

@app.put('/api/prefs/{key}')
def put_pref(key: str, req: dict, username: str = Depends(require_auth),
             request: Request = None):
    """保存一类个人配置（整体覆盖该 key 的 value）。"""
    if not _PREF_KEY_RE.match(key or ''):
        raise HTTPException(400, '配置键名不合法')
    value = req.get('value')
    try:
        s = json.dumps(value, ensure_ascii=False, separators=(',', ':'))
    except (TypeError, ValueError):
        raise HTTPException(400, '配置值必须可 JSON 序列化')
    if len(s.encode('utf-8')) > _PREF_VALUE_MAX:
        raise HTTPException(400, '配置过大（上限 64KB）')
    dbe('INSERT INTO user_prefs (username, key, value) VALUES (?,?,?) '
        'ON CONFLICT(username, key) DO UPDATE SET value=excluded.value, '
        'updated_at=datetime(\'now\',\'localtime\')', (username, key, s))
    audit_log(username, client_ip(request), 'pref_update', f'配置 {key}',
              '保存个人配置', 'success')
    return {'ok': True}

# （T-250g）偏好备份端点（/api/prefs/snapshots 系列）已移除：排序偏好保存功能已覆盖其场景

# ---------------- 登录页小精灵设置（T-0175/T-0177，仅超级管理员） ----------------
# 内置 386 张宝可梦精灵以保留分区名 __builtin__ 参与固定/随机选择；
# 上传图片按自定义分区管理（pet_zones / pet_images）。
BUILTIN_PET_ZONE = '__builtin__'
BUILTIN_PET_ZONE_LABEL = '内置精灵'
PET_SETTING_MAX_ZONE_LEN = 20
PET_SETTING_MAX_IMG_BYTES = 2 * 1024 * 1024   # 裁切产物 256×256 PNG，上限 2MB 留余量


def _parse_pet_setting(v: str) -> dict:
    """解析 login_pet 存储值 → 结构化设置。兼容三代格式：
    ''                              → 随机内置（T-013 原始语义）
    'N'（1~386）                    → 固定内置编号 N（T-0175）
    JSON {"mode","kind","no"/"image_id"/"zone"}（T-0177）
    非法值一律回退随机内置（登录页永不因脏配置挂掉）。"""
    s = (v or '').strip()
    if s.startswith('{'):
        try:
            d = json.loads(s)
        except Exception:
            return {'mode': 'random', 'kind': 'builtin'}
        mode = d.get('mode')
        if mode == 'fixed':
            if d.get('kind') == 'upload':
                try:
                    return {'mode': 'fixed', 'kind': 'upload', 'image_id': int(d['image_id'])}
                except Exception:
                    return {'mode': 'random', 'kind': 'builtin'}
            try:
                no = int(d.get('no') or 0)
            except Exception:
                no = 0
            if 1 <= no <= 386:
                return {'mode': 'fixed', 'kind': 'builtin', 'no': no}
            return {'mode': 'random', 'kind': 'builtin'}
        if mode == 'random':
            z = (d.get('zone') or '').strip()
            if z and z != BUILTIN_PET_ZONE:
                return {'mode': 'random', 'kind': 'zone', 'zone': z}
            return {'mode': 'random', 'kind': 'builtin'}
        return {'mode': 'random', 'kind': 'builtin'}
    if s.isdigit() and 1 <= int(s) <= 386:
        return {'mode': 'fixed', 'kind': 'builtin', 'no': int(s)}
    return {'mode': 'random', 'kind': 'builtin'}


def _pet_random_builtin() -> int:
    import random as _rnd
    return _rnd.randint(1, 386)


def _pet_random_from_zone(zone: str):
    """从指定分区随机挑一张已上传图片；分区不存在或无图返回 None（调用方回退）。"""
    rows = dbq('SELECT id FROM pet_images WHERE zone=? ORDER BY RANDOM() LIMIT 1', (zone,))
    return rows[0]['id'] if rows else None


def _pet_resolved_url(v: str) -> str:
    """把 login_pet 存储值解析为登录页可直接 <img src> 的地址。
    random 类设置在此处完成服务端随机（每次拉取 /api/login/notice 换一张）。"""
    p = _parse_pet_setting(v)
    if p['mode'] == 'fixed':
        if p['kind'] == 'upload':
            row = dbq('SELECT id FROM pet_images WHERE id=?', (p['image_id'],))
            if row:
                return '/pet/up/%d' % p['image_id']
            return '/pet/%d' % _pet_random_builtin()   # 图已被删 → 回退随机内置
        return '/pet/%d' % p['no']
    # random
    if p['kind'] == 'zone':
        iid = _pet_random_from_zone(p['zone'])
        if iid:
            return '/pet/up/%d' % iid
    return '/pet/%d' % _pet_random_builtin()


@app.get('/api/admin/pet')
def get_pet_setting(username: str = Depends(require_super)):
    """读取登录页小精灵设置（结构化）。"""
    p = _parse_pet_setting(_get_setting('login_pet', ''))
    out = {'mode': p['mode'], 'kind': p['kind'], 'no': p.get('no'),
           'image_id': p.get('image_id'), 'zone': p.get('zone', '')}
    return out

@app.post('/api/admin/pet')
def set_pet_setting(req: dict, username: str = Depends(require_super),
                    request: Request = None):
    """保存登录页小精灵设置（全局生效于所有用户的登录界面）。
    接受：{mode:'fixed', no:N}（内置）/ {mode:'fixed', image_id:N}（上传图）
         / {mode:'random', zone:'__builtin__'|分区名}。"""
    mode = (req.get('mode') or '').strip()
    desc = ''
    if mode == 'fixed':
        if req.get('image_id') is not None:
            try:
                iid = int(req['image_id'])
            except (TypeError, ValueError):
                raise HTTPException(400, 'image_id 不合法')
            if not dbq('SELECT 1 FROM pet_images WHERE id=?', (iid,)):
                raise HTTPException(404, '所选小精灵图片不存在（可能已被删除）')
            new = json.dumps({'mode': 'fixed', 'kind': 'upload', 'image_id': iid},
                             ensure_ascii=False, separators=(',', ':'))
            desc = '固定上传图片 #%d' % iid
        else:
            try:
                no = int(req.get('no') or 0)
            except (TypeError, ValueError):
                no = 0
            if not 1 <= no <= 386:
                raise HTTPException(400, '精灵编号必须在 1~386 之间')
            new = json.dumps({'mode': 'fixed', 'kind': 'builtin', 'no': no},
                             ensure_ascii=False, separators=(',', ':'))
            desc = '固定内置编号 %d' % no
    elif mode == 'random':
        z = (req.get('zone') or BUILTIN_PET_ZONE).strip()
        if z != BUILTIN_PET_ZONE:
            if not z:
                raise HTTPException(400, '随机范围分区名不能为空')
            if not dbq('SELECT 1 FROM pet_zones WHERE name=?', (z,)):
                raise HTTPException(404, '随机范围分区不存在')
        new = json.dumps({'mode': 'random', 'zone': z},
                         ensure_ascii=False, separators=(',', ':'))
        desc = '随机范围：' + (BUILTIN_PET_ZONE_LABEL if z == BUILTIN_PET_ZONE else z)
    else:
        raise HTTPException(400, '模式必须是 random / fixed')
    old = _get_setting('login_pet', '')
    _set_setting('login_pet', new)
    _record_state('login_pet', 'global', 'pet', old, new, username)
    audit_log(username, client_ip(request), 'pet_setting_update',
              '登录页小精灵', desc, 'success')
    return {'ok': True}


# ---------------- 小精灵分区与上传图片管理（T-0177，仅超级管理员） ----------------

def _pet_zone_row_check(name: str):
    if not dbq('SELECT 1 FROM pet_zones WHERE name=?', (name,)):
        raise HTTPException(404, '分区不存在')


@app.get('/api/admin/pet/zones')
def pet_zones_list(username: str = Depends(require_super)):
    """分区清单（内置分区固定在首位）+ 各分区图片数。"""
    rows = dbq('SELECT z.id, z.name, z.sort,'
               ' (SELECT COUNT(*) FROM pet_images i WHERE i.zone=z.name) AS count'
               ' FROM pet_zones z ORDER BY z.sort, z.id')
    zones = [{'id': 0, 'name': BUILTIN_PET_ZONE, 'sort': -1,
              'count': 386, 'builtin': True, 'label': BUILTIN_PET_ZONE_LABEL}]
    zones += [{'id': r['id'], 'name': r['name'], 'sort': r['sort'],
               'count': r['count'], 'builtin': False, 'label': r['name']}
              for r in rows]
    return {'zones': zones}

@app.post('/api/admin/pet/zones')
def pet_zone_create(req: dict, username: str = Depends(require_super),
                    request: Request = None):
    """新增分区：名称 1~20 字、去重；新分区排在最后。"""
    name = (req.get('name') or '').strip()
    if not name:
        raise HTTPException(400, '分区名不能为空')
    if len(name) > PET_SETTING_MAX_ZONE_LEN:
        raise HTTPException(400, '分区名最长 %d 字' % PET_SETTING_MAX_ZONE_LEN)
    if name == BUILTIN_PET_ZONE or name == BUILTIN_PET_ZONE_LABEL:
        raise HTTPException(400, '该名称为内置分区保留名')
    if dbq('SELECT 1 FROM pet_zones WHERE name=?', (name,)):
        raise HTTPException(409, '分区「%s」已存在' % name)
    mx = dbq('SELECT COALESCE(MAX(sort),-1) AS m FROM pet_zones')[0]['m']
    dbe('INSERT INTO pet_zones (name, sort) VALUES (?,?)', (name, mx + 1))
    audit_log(username, client_ip(request), 'pet_zone_create',
              '小精灵分区', '新增分区「%s」' % name, 'success')
    row = dbq('SELECT id FROM pet_zones WHERE name=?', (name,))
    return {'ok': True, 'id': row[0]['id'], 'name': name}

@app.put('/api/admin/pet/zones/{name}')
def pet_zone_rename(name: str, req: dict, username: str = Depends(require_super),
                    request: Request = None):
    """重命名分区：图片随迁（pet_images.zone）、随机范围引用随迁（login_pet）。
    校验与新增一致：1~20 字、非保留名、不与现有分区重名。"""
    new_name = (req.get('name') or '').strip()
    if not new_name:
        raise HTTPException(400, '分区名不能为空')
    if len(new_name) > PET_SETTING_MAX_ZONE_LEN:
        raise HTTPException(400, '分区名最长 %d 字' % PET_SETTING_MAX_ZONE_LEN)
    if new_name == BUILTIN_PET_ZONE or new_name == BUILTIN_PET_ZONE_LABEL:
        raise HTTPException(400, '该名称为内置分区保留名')
    if new_name == name:
        raise HTTPException(400, '新名称与当前名称相同')
    if not dbq('SELECT 1 FROM pet_zones WHERE name=?', (name,)):
        raise HTTPException(404, '分区不存在')
    if dbq('SELECT 1 FROM pet_zones WHERE name=?', (new_name,)):
        raise HTTPException(409, '分区「%s」已存在' % new_name)
    n = dbq('SELECT COUNT(*) AS c FROM pet_images WHERE zone=?', (name,))[0]['c']
    dbe('UPDATE pet_zones SET name=? WHERE name=?', (new_name, name))
    dbe('UPDATE pet_images SET zone=? WHERE zone=?', (new_name, name))
    # 随机范围指向旧名 → 引用随迁（登录页随机不中断）
    p = _parse_pet_setting(_get_setting('login_pet', ''))
    if p['mode'] == 'random' and p['kind'] == 'zone' and p['zone'] == name:
        old = _get_setting('login_pet', '')
        new_v = json.dumps({'mode': 'random', 'zone': new_name},
                           ensure_ascii=False, separators=(',', ':'))
        _set_setting('login_pet', new_v)
        _record_state('login_pet', 'global', 'pet', old, new_v, username)
    audit_log(username, client_ip(request), 'pet_zone_rename',
              '小精灵分区', '「%s」重命名为「%s」（图片 %d 张随迁）' % (name, new_name, n), 'success')
    return {'ok': True, 'name': new_name, 'moved_images': n}

@app.delete('/api/admin/pet/zones/{name}')
def pet_zone_delete(name: str, username: str = Depends(require_super),
                    request: Request = None):
    """删除分区：**连带删除分区下全部图片，不留存**（T-0181 用户要求，前端二次确认）。
    引用清理：固定形象引用了被删图片 → 回退随机内置；随机范围指向该分区 → 回退随机内置。"""
    if name == BUILTIN_PET_ZONE:
        raise HTTPException(400, '内置分区不可删除')
    _pet_zone_row_check(name)
    ids = [r['id'] for r in dbq('SELECT id FROM pet_images WHERE zone=?', (name,))]
    dbe('DELETE FROM pet_images WHERE zone=?', (name,))
    dbe('DELETE FROM pet_zones WHERE name=?', (name,))
    # 引用清理（登录页保持可用）：固定形象引用被删图片 / 随机范围指向被删分区 → 回退随机内置
    old = _get_setting('login_pet', '')
    p = _parse_pet_setting(old)
    need_reset = ((p['mode'] == 'fixed' and p['kind'] == 'upload' and p['image_id'] in ids)
                  or (p['mode'] == 'random' and p['kind'] == 'zone' and p['zone'] == name))
    if need_reset:
        new = json.dumps({'mode': 'random', 'zone': BUILTIN_PET_ZONE},
                         ensure_ascii=False, separators=(',', ':'))
        _set_setting('login_pet', new)
        _record_state('login_pet', 'global', 'pet', old, new, username)
    audit_log(username, client_ip(request), 'pet_zone_delete',
              '小精灵分区', '删除分区「%s」（连带删除图片 %d 张，不留存）' % (name, len(ids)), 'success')
    return {'ok': True, 'removed_images': len(ids)}

@app.get('/api/admin/pet/images')
def pet_images_list(zone: str = '', username: str = Depends(require_super)):
    """分区内图片清单（按 sort 升序；不含 data 载荷，url 走公开 /pet/up/{id}）。"""
    zone = (zone or '').strip()
    if zone == BUILTIN_PET_ZONE or not zone:
        return {'images': []}
    _pet_zone_row_check(zone)
    rows = dbq('SELECT id, name, sort, created_by, created_at FROM pet_images'
               ' WHERE zone=? ORDER BY sort, id', (zone,))
    return {'images': [{'id': r['id'], 'name': r['name'], 'sort': r['sort'],
                        'url': '/pet/up/%d' % r['id'],
                        'created_by': r['created_by'], 'created_at': r['created_at']}
                       for r in rows]}

@app.post('/api/admin/pet/images')
def pet_image_upload(req: dict, username: str = Depends(require_super),
                     request: Request = None):
    """上传一张小精灵图片（裁切确认后的 data URL）→ 挂到指定分区尾部。
    校验链：分区存在 → 名称长度 → 图片格式/大小 → 入库；任一失败即 400，不产生脏数据。
    T-0181：开放 SVG（服务端净化脚本内容后入库，公开直出附加沙箱响应头）。"""
    zone = (req.get('zone') or '').strip()
    if zone == BUILTIN_PET_ZONE:
        raise HTTPException(400, '内置分区为只读，不可上传图片')
    _pet_zone_row_check(zone)
    name = (req.get('name') or '').strip()[:50]
    data = _check_image_data_url(req.get('data') or '', PET_SETTING_MAX_IMG_BYTES,
                                 allow_svg=True)
    if not data:
        raise HTTPException(400, '图片数据为空')
    mx = dbq('SELECT COALESCE(MAX(sort),-1) AS m FROM pet_images WHERE zone=?',
             (zone,))[0]['m']
    dbe('INSERT INTO pet_images (zone, name, data, sort, created_by) VALUES (?,?,?,?,?)',
        (zone, name, data, mx + 1, username))
    row = dbq('SELECT id FROM pet_images WHERE zone=? ORDER BY id DESC LIMIT 1', (zone,))
    audit_log(username, client_ip(request), 'pet_image_upload',
              '小精灵分区「%s」' % zone, '上传图片 #%d%s' % (row[0]['id'],
              ('（%s）' % name) if name else ''), 'success')
    return {'ok': True, 'id': row[0]['id'], 'url': '/pet/up/%d' % row[0]['id']}

@app.put('/api/admin/pet/images/order')
def pet_image_reorder(req: dict, username: str = Depends(require_super),
                      request: Request = None):
    """持久化分区内拖拽/置顶排序：ids 必须恰好覆盖该分区全部图片（防漏防串区）。"""
    zone = (req.get('zone') or '').strip()
    if zone == BUILTIN_PET_ZONE or not zone:
        raise HTTPException(400, '内置分区为只读，不可排序')
    _pet_zone_row_check(zone)
    ids = req.get('ids') or []
    try:
        ids = [int(x) for x in ids]
    except (TypeError, ValueError):
        raise HTTPException(400, 'ids 必须是数字列表')
    cur = [r['id'] for r in dbq('SELECT id FROM pet_images WHERE zone=?', (zone,))]
    if sorted(ids) != sorted(cur):
        raise HTTPException(400, '排序列表与分区内图片不一致（请刷新后重试）')
    for i, iid in enumerate(ids):
        dbe('UPDATE pet_images SET sort=? WHERE id=?', (i, iid))
    audit_log(username, client_ip(request), 'pet_image_reorder',
              '小精灵分区「%s」' % zone, '调整图片顺序（%d 张）' % len(ids), 'success')
    return {'ok': True}

@app.delete('/api/admin/pet/images/{iid}')
def pet_image_delete(iid: int, username: str = Depends(require_super),
                     request: Request = None):
    """删除一张上传图片；若该图被「固定形象」引用 → 重置为随机内置。"""
    row = dbq('SELECT id, zone, name FROM pet_images WHERE id=?', (iid,))
    if not row:
        raise HTTPException(404, '图片不存在（可能已被删除）')
    dbe('DELETE FROM pet_images WHERE id=?', (iid,))
    p = _parse_pet_setting(_get_setting('login_pet', ''))
    if p['mode'] == 'fixed' and p['kind'] == 'upload' and p['image_id'] == iid:
        old = _get_setting('login_pet', '')
        new = json.dumps({'mode': 'random', 'zone': BUILTIN_PET_ZONE},
                         ensure_ascii=False, separators=(',', ':'))
        _set_setting('login_pet', new)
        _record_state('login_pet', 'global', 'pet', old, new, username)
    audit_log(username, client_ip(request), 'pet_image_delete',
              '小精灵分区「%s」' % row[0]['zone'],
              '删除图片 #%d%s' % (iid, ('（%s）' % row[0]['name']) if row[0]['name'] else ''),
              'success')
    return {'ok': True}


# ---------------- 状态快照：查询 / 回滚（T-013f，仅管理员） ----------------


@app.get('/api/admin/online')
def admin_online(username: str = Depends(require_super)):
    """当前已登录用户列表（#111 在线用户管理）。

    每行 = 最近一次登录的会话信息（#110 单点登录语义下每账号至多一个活会话）：
    login_at/ip 来自 users.last_login_*（登录成功时记录）；
    ws_count = 该账号当前存活的 WebSocket 连接数（>0 即在线）。
    """
    out = []
    # 姓名（#115）：账号绑定的成员姓名（team_members.account 关联），
    # 未绑定或同名返回空串 → 前端显示「—」
    for r in dbq('SELECT u.username, u.role, u.last_login_at AS login_at, u.last_login_ip AS ip,'
                 "(SELECT name FROM team_members WHERE account=u.username LIMIT 1) AS name "
                 'FROM users u '
                 "WHERE u.last_login_at != '' ORDER BY u.last_login_at DESC"):
        d = dict(r)
        d['ws_count'] = len(ws_mgr.conns.get(d['username'], set()))
        d['online'] = d['ws_count'] > 0
        out.append(d)
    return {'users': out}


class KickReq(BaseModel):
    username: str


@app.post('/api/admin/online/kick')
async def admin_online_kick(req: KickReq, username: str = Depends(require_super),
                            request: Request = None):
    """强制下线指定账号（#111）：会话代数 +1 → 其 token 立即失效，
    并向其全部 WebSocket 推 force_logout 即时弹出。禁止踢自己。
    """
    if req.username == username:
        raise HTTPException(400, '不能强制下线你自己（会把自己踢回登录页）')
    u = get_user(req.username)
    if not u:
        raise HTTPException(404, '账号不存在')
    seq = int(u.get('active_seq') or 0) + 1
    dbe('UPDATE users SET active_seq=? WHERE username=?', (seq, req.username))
    kicked_ws = 0
    for old_ws in list(ws_mgr.conns.get(req.username, set())):
        try:
            await old_ws.send_text(json.dumps({'type': 'force_logout', 'by': req.username},
                                              ensure_ascii=False))
            kicked_ws += 1
        except Exception:
            pass
        # 主动从在线表移除（#113）：不能等客户端自己关——那中间窗口里
        # 该账号的重复登录仍会被「已在线」判定拒绝。
        ws_mgr.disconnect(old_ws, req.username)
    audit_log(username, client_ip(request), 'update', '在线用户管理',
              f'强制下线账号 {req.username}（会话代数 → {seq}，断开 {kicked_ws} 条连接）', 'success')
    return {'ok': True, 'username': req.username, 'ws_kicked': kicked_ws}


@app.get('/api/login/lock-status')
def login_lock_status(username: str = ''):
    """登录前查询账号的锁定状态（供登录页提示剩余冷却时间）。"""
    if not username:
        return {'blocked': False, 'retry_after': 0, 'message': ''}
    blocked, left, tip = _login_lock_state(username)
    return {'blocked': blocked, 'retry_after': left, 'message': tip}


class LoginLockResetReq(BaseModel):
    username: str = ''


@app.get('/api/admin/login-locks')
def list_login_locks(username: str = Depends(require_admin)):
    """管理员查看登录锁定列表。"""
    rows = dbq("""SELECT username, fail_count, last_fail_ts, locked, last_ip, updated_at
                    FROM login_attempts ORDER BY fail_count DESC, updated_at DESC""")
    now = time.time()
    out = []
    for r in rows:
        d = dict(r)
        cnt = int(d.get('fail_count') or 0)
        left = 0
        if not int(d.get('locked') or 0) and cnt >= LOGIN_FAIL_THRESHOLD:
            left = max(0, int(LOGIN_COOLDOWN - (now - float(d.get('last_fail_ts') or 0))))
        d['retry_after'] = left
        d['locked'] = bool(int(d.get('locked') or 0)) or cnt >= LOGIN_LOCK_THRESHOLD
        out.append(d)
    return {'locks': out, 'thresholds': {'fail': LOGIN_FAIL_THRESHOLD,
                                         'cooldown': LOGIN_COOLDOWN,
                                         'lock': LOGIN_LOCK_THRESHOLD}}


@app.post('/api/admin/login-lock/reset')
def reset_login_lock(req: LoginLockResetReq, username: str = Depends(require_admin),
                     request: Request = None):
    """管理员重置账号的登录失败计数 / 解除锁定。"""
    target = (req.username or '').strip()
    if not target:
        raise HTTPException(400, '请指定账号')
    dbe('DELETE FROM login_attempts WHERE username=?', (target,))
    audit_log(username, client_ip(request), 'login_lock_reset', target,
              f'管理员重置登录锁定状态：{target}', 'success')
    return {'ok': True, 'username': target}

@app.post('/api/logout')
def logout(username: str = Depends(require_auth), request: Request = None):
    audit_log(username, client_ip(request), 'logout', '账号登出', '登出系统', 'success')
    return {'ok': True}

@app.get('/api/me')
def me(username: str = Depends(require_auth)):
    boards, columns = user_allowed(username)
    allb = _all_boards()
    if boards is not None:
        allb = [b for b in allb if b['board_id'] in boards]
    # 个人看板排序（#101）：顶部目录带 / 外部目录（groupBoardsByDept 保持
    # ME.boards 原序渲染）随之生效 —— 看板管理与目录显示顺序保持一致
    allb = _apply_board_order(allb, username)
    # 归属部门（board_config）：目录树按部门分组折叠用。
    # 未在「看板管理」里配置归属的看板 dept=''，前端归入「未配置」节点，不会丢失。
    _nmap_me = {r['id']: dict(r) for r in dbq('SELECT id, name, node_type FROM org_nodes')}
    dept_map = {r['board_id']: (r['dept'], _dept_node_of_board(r['dept'], r['dept_node_id'], _nmap_me))
                for r in dbq('SELECT board_id, dept, dept_node_id FROM board_config')}
    # 人员选择层级约束（2026-11-04）：板块弹窗的选人池 = **所属看板**的负责人与参与人
    # → /api/me 每看板下发 owner / participants（boards 表字段，_all_boards 不查这两列）
    _acl_map = {r['board_id']: (r['owner'] or '', r['participants'] or '')
                for r in dbq('SELECT board_id, owner, participants FROM boards')}
    # #205r（2026-11-18）：看板 tab 标题后的「板块数量」徽标 —— 一次分组查询，
    # 每看板下发 col_count（板块总数口径；数量徽标非权限边界。board_columns 无 deleted 列）
    # T-213：结存板块不计入徽标 n/N（sealed=0）
    _col_counts = {r['board_id']: r['n']
                   for r in dbq('SELECT board_id, COUNT(*) AS n FROM board_columns '
                                'WHERE IFNULL(sealed,0)=0 GROUP BY board_id')}
    boards_out = []
    # T-267i245（用户 2026-12-09）：协同人员账号下发 —— 板块/事项的负责人与参与人允许选到协同人
    _collab_map = {r['board_id']: (r['collab_accounts'] or '')
                   for r in dbq('SELECT board_id, collab_accounts FROM boards')}
    for b in allb:
        item = dict(b)
        item['collab_accounts'] = _collab_map.get(b['board_id'], '')
        item['col_count'] = _col_counts.get(b['board_id'], 0)   # #205r 板块数量徽标
        dn, dnode = dept_map.get(b['board_id'], ('', 0))
        item['dept'] = dn
        item['dept_node_id'] = dnode or 0
        # T-267i383（用户 2026-12-11）：看板所属**小组**下发（看板 tab 的小组筛选用）
        _bnid = _wk_board_group_node(b['board_id'])
        item['group_node_id'] = int(_bnid or 0)
        item['group_name'] = _wk_node_name(_bnid) if _bnid else ''
        item['owner'], item['participants'] = _acl_map.get(b['board_id'], ('', ''))
        item['owner'] = board_owner(b['board_id'])   # 实时负责人（绑定小组的组长）
        # T-267i280（用户 2026-12-10「板块的筛选来源于看板，为何要频繁同步」）：
        #   专项看板的参与人**实时按小组成员下发**，前端板块选人池直接用，不必等谁去保存同步。
        _spm = _special_board_members(b['board_id'])
        if _spm is not None:
            item['participants'] = ','.join(sorted(_spm))
        # 归属部门约束读取过滤（2026-11-17 用户要求「读取时均被过滤清理」）：
        # 与看板管理 bcFilterAclByDept 同口径——ACL 中不属于归属部门的人员不下发。
        # （前端 aclAccsInDept 双保险仍在；此处收口保证任何读取方一致。）
        try:
            # #205q：读过滤 = 归属部门池 ∪ 协同部门成员（与看板写校验同口径）
            _dpool = _board_allowed_accounts(b['board_id'])
            if _dpool is not None:
                _o = (item['owner'] or '').strip()
                _ps = [x.strip() for x in (item['participants'] or '').split(',') if x.strip()]
                item['owner'] = _o if (_o and _o in _dpool) else ''
                item['participants'] = ','.join([x for x in _ps if x in _dpool])
            # 协同部门名称下发（前端 colPickPool 选人池计算用）
            item['collab_depts'] = _collab_dept_names(b['board_id'])
        except Exception:
            pass
        # 板块弹窗的负责人/参与人指派门槛（2026-11-04 / T-0185 修订）：与后端写接口**同一判定**，
        # 前端不再手写 is_admin（#43 同款问题的教训）。
        #   can_edit          → 可指派板块参与人（板块负责人及以上，看板/架构负责人继承）
        #   can_assign_owner  → 可指派板块负责人（T-0185：看板负责人及以上，上级权逐层下放）
        _chain = perm_chain(board_id=b['board_id'])
        item['can_edit'] = perm_check_pass(username, _chain, OP_UPDATE, LV_BOARD_OWNER)
        item['can_assign_owner'] = perm_check_pass(username, _chain, OP_ASSIGN_OWNER, LV_BOARD_OWNER,
                                                   min_level=LV_BOARD_OWNER)
        boards_out.append(item)
    # 板块级权限信息（供前端配置/展示）
    col_info = None
    if columns is not None:
        col_info = {bid: sorted(cols) for bid, cols in columns.items()}
    # 个人资料（头像 / 个人照片 / 个人状态 / 基本信息）—— 顶栏状态栏与个人界面使用
    prof = dbq('SELECT avatar, photo, status_text, gender, hire_date, birth_date,'
               ' native_province, native_city, phone, political_status'
               ' FROM users WHERE username=?', (username,))
    if prof:
        p = prof[0]
        avatar, photo, status_text = p['avatar'], p['photo'], p['status_text']
        _basic = {k: (p[k] or '') for k in ('gender', 'hire_date', 'birth_date',
                    'native_province', 'native_city', 'phone', 'political_status')}
    else:
        avatar = photo = status_text = ''
        _basic = {k: '' for k in ('gender', 'hire_date', 'birth_date',
                    'native_province', 'native_city', 'phone', 'political_status')}
    # 显示名：顶栏展示「姓名(账号)」；账号未绑定成员时只显示账号
    display_name = _member_display_name(username)
    # 成员 ID（#152 个人界面展示用）：账号绑定的成员编号；未绑定 = None
    mrow = dbq('SELECT id, name, emp_no, departments FROM team_members WHERE account=? LIMIT 1', (username,))
    member_id = mrow[0]['id'] if mrow else None
    # 工号（#153）：作为「ID」的展示值；未绑定/未导入时前端回退成员编号
    emp_no = (mrow[0]['emp_no'] or '') if mrow else ''
    # 部门（#165）：成员维度单一来源列；dept_options = 前两级架构节点（个人界面多选选项）
    member_depts = ([x.strip() for x in (mrow[0]['departments'] or '').split(',') if x.strip()]
                    if mrow else [])
    # 部门清单：**按权限过滤** —— 只保留该账号**有可见看板**的部门。
    # ⚠️ 此前用 _dept_order()（架构里的全部部门）→ 普通用户的目录树会列出
    #    自己无权访问的部门（如「管理部 0」），既暴露无权部门的组织信息，
    #    又让用户以为那里真的有事但点进去是空的。
    #    语义与 /api/cards 的可见范围保持一致：**看不到的部门就不出现**。
    #    管理员（boards=None=全部）仍看到全部部门。
    if boards is None:
        dept_list = _dept_order()
    elif is_admin(username):
        # T-213-bis-2（2026-11-24）：管理员**恒显示全部部门**——#205ad 后 admin 的
        # boards 在存在封存看板时变为显式集合（allb-arch），会落入下方"有可见看板
        # 才显示"的过滤 → 无看板部门（管理部等）从目录树消失（用户实测截图反馈）。
        # 管理员权限独立于架构外，与 boards=None 同语义。
        dept_list = _dept_order()
    else:
        seen = {item.get('dept') for item in boards_out if item.get('dept')}
        # 2026-11-05 用户规则：中心（财务中心）在目录树**恒显示** ——
        # 组织架构可见性不受看板任命影响；用户看不到中心归属的看板时，
        # 点进去的看板列表为空。其余部门仍按「有可见看板」过滤。
        center_names = {r['name'] for r in _dept_nodes() if r['node_type'] == 'center'}
        dept_list = [d for d in _dept_order() if d in seen or d in center_names]
    # 我管理的看板 / 板块（2026-11-02 负责人语义）：
    #   负责人 = 管理权（可改该看板 / 板块的基本信息），不代表可见性。
    #   前端据此决定「看板管理」入口是否显示给非管理员。
    managed_boards = [r['board_id'] for r in
                      dbq('SELECT board_id FROM boards WHERE owner=? AND owner<>?', (username, ''))]
    managed_columns = [r['col_key'] for r in
                       dbq('SELECT col_key FROM board_columns WHERE owner=? AND owner<>?', (username, ''))]
    # 权限画像（2026-11-03）：前端据此**动态渲染可配置范围**。
    # ⚠️ 判定口径全部来自 perm.py（effective_level），前端不做二次推断。
    arch_scope = sorted(_arch_scope_nodes(dbq, username))       # 我管辖的架构节点（含后代）
    leader_nodes = sorted(_arch_leader_nodes(dbq, username))    # 我担任负责人的节点
    # 可配置的看板（2026-11-03）：入口渲染需要这个数字，
    # ⚠️ **不能在前端数** —— 前端的看板列表要等打开看板管理才加载，首屏为空会误判成「无权限」。
    editable_boards = []
    if not is_admin(username):
        for b in dbq('SELECT board_id FROM boards'):
            if perm_check_pass(username, perm_chain(board_id=b['board_id']),
                               OP_UPDATE, LV_BOARD_OWNER):
                editable_boards.append(b['board_id'])
    # 人员管理权限位（T-191d）：部门负责人及以上可见入口；
    # staff_scope_all = True（总经理/中心负责人/管理员）→ 全部人员，False → 仅本部门。
    _sp = _staff_perm(username)
    # #205ad 封存/启用看板入口显隐：架构负责人角色（任一节点任命）或管理员/超管。
    # ⚠️ 与后端 archive 端点的 perm_check_arch_scope 口径一致；
    #   权限体系关闭（PERM_ENABLED=False）时后端放行所有人 → 这里恒 True 保持一致。
    arch_owner = True if not PERM_ENABLED else (
        username == SUPER_ADMIN or is_admin(username) or bool(leader_nodes))
    # #205ad-cis：「＋ 新建看板」入口显隐 = 部门负责人及以上（组长排除），
    # 与 POST /api/boards 的 _arch_head_nodes 校验完全同口径
    can_create_board = True if not PERM_ENABLED else (
        username == SUPER_ADMIN or is_admin(username) or bool(_arch_head_nodes(dbq, username)))
    # T-211 综合看板能力位：syn_edit_depts = 默认可见（=可编辑）部门；syn_depts = 可见（含追加）
    # T-267i297（用户 2026-12-10「文书不具备综合配置的权限」）：综合配置编辑权**不含文书** ——
    #   文书只给【综合看板】入口（用于打开方案弹窗启用文书版面）。
    _syn_edit = _syn_default_depts(username)
    # T-237（2026-11-26 用户需求2）：综合看板按钮显隐 —— 追加接收部分只按 **active** 方案判定：
    # 接受任一方案 → 显示；退出全部方案 → 自动隐藏。有接收行（含 exited）的架构不再回落
    # 旧归属（syn_config_member）；无接收行的存量归属照旧；默认可见人员恒显示（不受退出影响）。
    _sm_active, _sm_any = set(), set()
    try:
        for r in dbq("SELECT DISTINCT dept_node_id, status FROM syn_scheme_member WHERE username=?",
                     (username,)):
            _sm_any.add(r['dept_node_id'])
            if r['status'] in ('active', 'accepted'):   # #129b：accepted（已接受未勾选）也显示按钮
                _sm_active.add(r['dept_node_id'])
    except Exception:
        pass
    _cm_legacy = set()
    try:
        _cm_legacy = {r['dept_node_id'] for r in
                      dbq('SELECT dept_node_id FROM syn_config_member WHERE member=?', (username,))}
    except Exception:
        pass
    # T-267i296（用户 2026-12-10「文书没有综合看板和综合配置」）：**文书默认具备综合看板入口** ——
    #   否则进不了方案选择弹窗，也就打不开【文书版面】。仅给入口（可见），不给编辑权。
    _clerk_nodes_me = _clerk_nodes(username)
    syn_depts = sorted(_syn_edit | _sm_active | (_cm_legacy - _sm_any) | _clerk_nodes_me)
    return {'username': username, 'display_name': display_name, 'boards': boards_out, 'role': user_role(username),
            'can_edit': can_edit(username), 'is_admin': is_admin(username),
            # T-267i332：可改派板块负责人的看板（部门长专属；管理员=全部）——前端据此禁/启用负责人字段
            'dept_head_boards': ([] if not (is_admin(username) or username == SUPER_ADMIN) else
                                 [r['board_id'] for r in dbq('SELECT board_id FROM boards')])
                                or [r['board_id'] for r in dbq('SELECT board_id FROM boards')
                                    if _can_set_column_owner(username, r['board_id'])],
            'is_super': username == SUPER_ADMIN,   # #111 在线用户管理：前端按此显隐入口
            'arch_owner': arch_owner,              # #205ad 封存/启用看板入口显隐
            'can_create_board': can_create_board,  # #205ad-cis 新建看板入口显隐（部门负责人及以上）
            'syn_edit_depts': sorted(_syn_edit),   # T-211 综合配置按钮显隐（默认可见人员）
            'syn_depts': syn_depts,                # T-211/T-237 综合看板按钮显隐（默认 ∪ active 接收）
            # T-267i295：本人启用了【文书版面】的架构节点（前端事项链接穿透用）
            'clerk_view_depts': [r['dept_node_id'] for r in dbq(
                'SELECT dept_node_id FROM syn_clerk_view WHERE clerk=?', (username,))],
            # T-267i307：每项对应的文书角色（前端按当前周报视角选对应的综合看板）
            'clerk_view_roles': {r['dept_node_id']: r['role_key'] for r in dbq(
                'SELECT dept_node_id, role_key FROM syn_clerk_view WHERE clerk=?', (username,))},
            'dept_names': {r['id']: r['name'] for r in dbq('SELECT id, name FROM org_nodes')},
            'syn_invite_count': dbq('SELECT COUNT(*) n FROM syn_config_invite '
                                    'WHERE member=? AND status=?', (username, 'pending'))[0]['n'],  # T-225
            'can_manage_staff': _sp[0],            # T-191d 人员管理入口显隐（部门负责人及以上）
            'can_config_dims': _can_config_dims(username),   # T-267i395 维度配置入口（管理员/架构负责人）
            'staff_scope_all': _sp[1],             # T-191d True=全部部门 / False=仅本部门
            'login_notice': _get_setting('login_notice', ''),  # T-013b：超管「登入通知」字段回显（个人状态不受影响）
            'avatar': avatar, 'photo': photo, 'status_text': status_text,
            'member_id': member_id,                # #152 个人界面展示：绑定的成员编号（未绑定=None）
            'emp_no': emp_no,                      # #153 工号：ID 列的展示值（未导入时回退成员编号）
            'departments': member_depts,           # #165 部门（多选，成员维度单一来源）
            'dept_options': [{'id': r['id'], 'name': r['name'], 'node_type': r['node_type']}
                             for r in _top2_dept_nodes()],   # #165 个人界面部门多选选项（前两级）
            **_basic,                              # #152 基本信息：性别/入司时间/出生日期/籍贯/手机/政治面貌
            'allowed_columns': col_info,
            'managed_boards': managed_boards,      # 我是负责人的看板
            'managed_columns': managed_columns,    # 我是负责人的板块
            # ↓↓↓ 权限画像（新增）
            'arch_scope': arch_scope,              # 我管辖的架构节点 id（含后代）
            'arch_leader_nodes': leader_nodes,     # 我担任负责人的节点 id
            'is_arch_owner': bool(leader_nodes),   # 是否架构负责人
            'editable_boards': editable_boards,    # 我能配置基本信息的看板（管理员=全部，前端不依赖列表加载时机）
            'depts': dept_list}   # 有序部门清单（**按权限过滤**：只含有可见看板的部门）

@app.get('/api/filter-options')
def filter_options(board_ids: Optional[str] = None, status: Optional[str] = None,
                   q: Optional[str] = None, cc: Optional[str] = None,
                   person: Optional[str] = None, week: Optional[str] = None,
                   years: Optional[str] = None, due_dates: Optional[str] = None,
                   username: str = Depends(require_auth)):
    """筛选栏候选项：人员（负责人）名单 + 参与人名单 + 周数名单。

    · 人员候选 = **当前账号可见范围内**的事项里出现过的负责人姓名（去重、排序）。
      越权事项的负责人不会出现在这里 —— 筛选项本身也遵守权限过滤。
    · 周数候选 = 同理，取可见范围内出现过的 week_no。
    · 两者都作为「可输入下拉」的候选：前端允许手工输入任意文本，
      输入的内容按同样的语义参与过滤（找不到就查不到结果）。
    · #205i（2026-11-18）：支持带筛选参数（board_ids/status/q/cc/person/week/
      years/due_dates）——候选基于**当前筛选结果**聚合：负责人树/参与人树的
      「全选」只对筛选范围内出现的人员生效，名单之外天然排除。
      cc_people = 筛选结果事项的参与人姓名名单（参与人树级联用）。
    """
    boards, columns = user_allowed(username)
    # ⚠️ 必须带 board_id / column_id —— perm_pass() 要用它们做两级过滤，
    #    只 SELECT owner/week_no 会抛 KeyError（非管理员调用时 500）。
    # #205i：带筛选参数时改用 _filter_cards_for_user（与 /api/cards 同一套过滤），
    #   返回的卡片 dict 自带 owner/cc —— 候选聚合基于当前筛选结果。
    if any(x is not None for x in (board_ids, status, q, cc, person, week, years, due_dates)):
        cards_f, _w2, _c2 = _filter_cards_for_user(
            username, boards, columns,
            board_ids=board_ids, status=status, q=q, cc=cc, person=person,
            week=week, years=years, due_dates=due_dates)
        departed_names = {r['name'] for r in dbq("SELECT name FROM team_members WHERE status='departed'")}
        people, cc_people, weeks = set(), set(), set()
        for c in cards_f:
            for n in _people_split(c.get('owner') or ''):
                n = _p_names(n)                       # T-267i430：账号 → 中文姓名（筛选候选展示）
                if n and n not in departed_names:
                    people.add(n)
            for n in (c.get('cc') or '').split(';'):
                n = n.strip()
                if n and n not in departed_names:
                    cc_people.add(n)
            # #205p：多周按「;」拆分
            for w in str(c.get('week_no') or '').split(';'):
                w = w.strip()
                if w:
                    weeks.add(w)
        return {'people': sorted(people), 'cc_people': sorted(cc_people),
                'weeks': sorted(weeks)}
    rows = filter_rows(dbq('SELECT owner, week_no, board_id, column_id FROM cards WHERE deleted=0'),
                       boards, columns)
    people, weeks = set(), set()
    # T-013c：离岗成员不再出现在人员筛选候选里（历史数据展示不受影响，
    #   只是不能再作为筛选条件选中）
    departed_names = {r['name'] for r in dbq("SELECT name FROM team_members WHERE status='departed'")}
    for r in rows:
        for n in _people_split(r.get('owner') or ''):
            n = _p_names(n)                           # T-267i430：账号 → 中文姓名
            if n and n not in departed_names:
                people.add(n)
        # #205p：多周按「;」拆分
        for w in str(r.get('week_no') or '').split(';'):
            w = w.strip()
            if w:
                weeks.add(w)
    return {'people': sorted(people), 'weeks': sorted(weeks, key=week_sort_key)}


@app.get('/api/overview')
def overview(board_id: Optional[str] = None, board_ids: Optional[str] = None,
             username: str = Depends(require_auth)):
    boards, columns = user_allowed(username)
    rows = filter_rows(dbq("SELECT board_id, board_name, status, owner, column_id FROM cards WHERE deleted=0 AND parent_id=''"), boards, columns)
    # 按板块过滤统计：前端切换板块时带 board_id → 统计带只反映当前板块，
    # 否则会出现「切到别的板块、数字却还是上一个板块的」。
    # ⚠️ board_id 为空串 = 不按板块过滤（全局统计），保持既有语义。
    # 多看板（2026-11-04）：board_ids 逗号分隔 → 统计带反映多选看板的合计。
    if board_ids and not board_id:
        _bset = {x.strip() for x in board_ids.split(',') if x.strip()}
        if _bset:
            rows = [r for r in rows if r['board_id'] in _bset]
    elif board_id:
        rows = [r for r in rows if r['board_id'] == board_id]
    names = {}
    by_board = defaultdict(lambda: {'total': 0, 'done': 0, 'progressing': 0, 'notstarted': 0})
    owner_cnt, owner_done = defaultdict(int), defaultdict(int)
    for r in rows:
        names[r['board_id']] = r['board_name']
        by_board[r['board_id']]['total'] += 1
        if r['status'] == 'done':
            by_board[r['board_id']]['done'] += 1
        elif r['status'] == 'progressing':
            by_board[r['board_id']]['progressing'] += 1
        elif r['status'] == 'notstarted':
            by_board[r['board_id']]['notstarted'] += 1
        for name in _people_split(_p_names(r['owner'] or '')):      # T-267i430：账号 → 姓名后聚合
            if not name:
                continue
            owner_cnt[name] += 1
            if r['status'] == 'done':
                owner_done[name] += 1
    board_stats = []
    for bid in sorted(by_board):
        s = by_board[bid]
        board_stats.append({'board_id': bid, 'board_name': names.get(bid, bid),
            'total': s['total'], 'done': s['done'],
            'progressing': s['progressing'],
            'notstarted': s['notstarted'],
            'open': s['total'] - s['done'] - s['progressing'] - s['notstarted'],
            'done_rate': round(s['done'] / s['total'] * 100, 1) if s['total'] else 0})
    owner_stats = [{'owner': o, 'total': owner_cnt[o], 'done': owner_done.get(o, 0)}
                   for o in owner_cnt]
    owner_stats.sort(key=lambda x: -x['total'])
    return {'total': sum(s['total'] for s in board_stats),
            'done': sum(s['done'] for s in board_stats),
            'progressing': sum(s['progressing'] for s in board_stats),
            'notstarted': sum(s['notstarted'] for s in board_stats),
            'open': sum(s['open'] for s in board_stats),
            'boards': board_stats, 'owners': owner_stats[:20]}

def _status_text(st):
    """状态 → 中文文案（与前端 statusText 同口径）"""
    return '已完成' if st == 'done' else ('进行中' if st == 'progressing' else ('未开始' if st == 'notstarted' else '未完成'))


def _completion_text(st):
    """板块完成情况 → 中文文案（与事项 status 同一套语义）"""
    return '已完成' if st == 'done' else ('进行中' if st == 'progressing' else ('未开始' if st == 'notstarted' else '未完成'))


def _filter_cards_for_user(username, boards, columns, *, board_id=None, board_ids=None,
                            status=None, owner=None, column=None, q=None,
                            created_start=None, created_end=None, cc=None, week=None,
                            person=None, years=None, due_dates=None,
                            card_id=None, parent_id=None,
                            level='top', board_set=None, sealed_mode='hide'):
    """按用户可见范围 + 页面筛选条件过滤事项（**列表与导出共用**）

    返回 (mine, week_options, col_hit_keys)：
      mine         —— 过滤后的事项行（dict 列表）
      week_options —— 当前范围内出现过的周数集合（按 年*100+周号 排序）
      col_hit_keys —— 搜索命中板块的 col_key 集合

    ⚠️ 参数与 /api/cards 的查询参数**一一对应**，保证「页面筛选 → 导出结果」一致。
    """
    # 创建日期区间：条件下推到 SQL（substr 取日期部分，带时分秒也能正确比较）
    cf = _norm_date(created_start)
    ct = _norm_date(created_end)
    if cf and ct and cf > ct:
        cf, ct = ct, cf          # 起止颠倒时自动纠正
    if cf or ct:
        w, p = ['deleted=0'], []
        if cf:
            w.append('substr(created,1,10) >= ?')
            p.append(cf)
        if ct:
            w.append('substr(created,1,10) <= ?')
            p.append(ct)
        pool = [dict(r) for r in dbq('SELECT * FROM cards WHERE ' + ' AND '.join(w), p)]
    else:
        pool = [dict(r) for r in dbq('SELECT * FROM cards WHERE deleted=0')]
    # T-213 板块结存：结存板块下的事项一并隐藏（板块不可见 → 事项无处展示）
    _sealed_keys = {(r['board_id'] + '::' + r['column_name'])
                    for r in dbq('SELECT board_id, column_name FROM board_columns '
                                 'WHERE IFNULL(sealed,0)=1')}
    # T-267i390（用户 2026-12-14）：结存可见性三态 —— hide(默认)/only/show
    if sealed_mode == 'only':
        pool = [r for r in pool if (r['board_id'] + '::' + (r['column_name'] or '')) in _sealed_keys]
    elif sealed_mode != 'show' and _sealed_keys:
        pool = [r for r in pool if (r['board_id'] + '::' + (r['column_name'] or '')) not in _sealed_keys]
    mine = filter_rows(pool, boards, columns)
    # 事项级身份过滤（#113 严格口径）：非管理员用户仅展示满足**任一**身份的事项
    #   —— 事项负责人 / 事项参与人 / 上级板块负责人 / 上级看板负责人 / 架构负责人。
    # 递归生效：板块层已先行过滤（filter_rows）—— 被过滤板块下的事项整体不展示，
    # 不因「事项负责人/参与人」身份放行（对用户而言该板块不存在，事项无处挂载）。
    # ⚠️ 身份按**数据归属**判定（负责人/参与人名单含我，分号分隔比对账号与姓名）；
    #    管理员（boards=None 全量）不受此过滤。严格不放宽、无特例 ——
    #    板块无负责人/参与人但事项有属数据问题，由数据修正解决（用户确认）。
    #    T-213-bis 修复（2026-11-24）：#205ad 起 admin 的 boards 改为**显式集合**
    #    （allb-arch，排除封存看板）——「boards is not None」不再等价于「普通用户」，
    #    管理员也会落进本过滤且身份不命中真实看板（owner 是各部门负责人）→
    #    admin 视角事项全空（本地 verify 端到端 0 条实录）。补 is_admin 豁免，
    #    与原注释「管理员不受此过滤」的语义对齐。
    if boards is not None and not is_admin(username):
        _bowners = {r['board_id']: (r['owner'] or '').strip()
                    for r in dbq('SELECT board_id, owner FROM boards')}
        _cowners = {}
        _cparts_id = {}
        _cparts_name = {}
        for r in dbq('SELECT board_id, column_id, column_name, owner, participants FROM board_columns'):
            _cowners[(r['board_id'], r['column_id'])] = (r['owner'] or '').strip()
            _cparts_id[(r['board_id'], r['column_id'])] = (r['participants'] or '').strip()
            _cparts_name[(r['board_id'], r['column_name'] or '')] = (r['participants'] or '').strip()
        _leader_b = _leader_scope_boards(username)
        _me = {username, _account_member_name(username)} - {''}
        def _me_hit(s):
            # 账号字段用逗号分隔（participants），姓名字段用分号（owner/cc）→ 两者都拆
            return any(x.strip() in _me
                       for x in (s or '').replace(',', ';').split(';') if x.strip())
        def _card_ident_hit(r):
            if _bowners.get(r['board_id']) == username:             # 上级看板负责人
                return True
            if r['board_id'] in _leader_b:                          # 架构负责人
                return True
            if _cowners.get((r['board_id'], r.get('column_id') or '')) == username:
                return True                                         # 上级板块负责人
            # T-267i191（用户 2026-12-07）：**上级板块参与人**可见该板块下**全部事项** ——
            #   事项负责人/参与人不是事项可见的必要条件（板块参与 = 对该板块内全部事项可见）。
            _cparts = (_cparts_id.get((r['board_id'], r.get('column_id') or ''))
                       or _cparts_name.get((r['board_id'], r.get('column_name') or '')))
            if _me_hit(_cparts):
                return True
            return _me_hit(r.get('owner')) or _me_hit(r.get('cc'))  # 事项负责人 / 事项参与人
        # T-232（2026-11-25 用户需求）：综合看板**追加可见人**的事项级同步。
        # T-229 已授予看板壳 + 白名单板块（col_grant），但本层身份过滤会把这些
        # 板块下的事项剔光（追加人无事项身份）→ 板块空壳。现对综合授予范围内
        # （_SYN_CTX 的 boards ∩ cols）的事项**豁免身份过滤** —— 白名单板块下的
        # 全部父子事项（子事项随板块可见性在 get_card_children 递归返回，天然
        # 覆盖任意层级）对追加人整体可见，与「板块本身可见」口径一致。
        # 作用域仍严格限定综合模式（无 syn_depts 的请求 _SYN_CTX 为空，行为不变）。
        _g = _SYN_CTX.get()
        _syn_scope = None
        if _g and _g.get('username') == username and (_g.get('boards') or _g.get('cols')):
            _syn_scope = (_g.get('boards') or set(), _g.get('cols') or {})

        def _syn_hit(r):
            if _syn_scope is None:
                return False
            gb, gc = _syn_scope
            if r['board_id'] not in gb:
                return False
            cols = gc.get(r['board_id'])
            return cols is None or (r.get('column_id') or '') in cols
        # T-267i307（用户 2026-12-10「可见不能仅限于到板块，要到事项」）：
        #   【文书版面】授予的看板 → 其下**全部事项**对文书/部门长/总经理可见，
        #   不再被事项级身份过滤（负责人/参与人）剔掉。仅综合看板上下文生效（文书本人）。
        _cv_boards = set()
        try:
            _in_syn_ctx = bool(_g and _g.get('username') == username)
            for _n in _clerk_view_grant_nodes(username, include_self=_in_syn_ctx):
                _cv_boards |= _clerk_view_scope_boards(_n)
        except Exception:
            _cv_boards = set()
        mine = [r for r in mine if _syn_hit(r) or (r['board_id'] in _cv_boards) or _card_ident_hit(r)]
    # 层级过滤：card_id 精确查询不受层级限制；parent_id → 该父项的子事项；
    # level='top' → 只看顶层；level='all' → 全部层级（导出用）
    if card_id:
        mine = [r for r in mine if r['card_id'] == card_id]
    elif parent_id:
        mine = [r for r in mine if r.get('parent_id') == parent_id]
    elif level == 'top':
        mine = [r for r in mine if not r.get('parent_id')]
    # 看板维度
    if board_set is not None:
        mine = [r for r in mine if r['board_id'] in board_set]
    elif board_id:
        mine = [r for r in mine if r['board_id'] == board_id]
    elif board_ids:
        _bset = {x.strip() for x in board_ids.split(',') if x.strip()}
        if _bset:
            mine = [r for r in mine if r['board_id'] in _bset]
    # 归属年份（绑定在板块层）—— 在一切统计之前生效
    if years:
        yset = {y.strip() for y in years.split(',') if y.strip()}
        if yset:
            # T-267i143（2026-12-04 修「事项全部消失」）：**优先按 column_id 映射**。
            # 原实现只用 (board_id, column_name) 作键 —— 板块改名后 cards.column_name
            # 仍是旧名，一条都匹配不上，years 过滤把整块列表清空
            # （前端默认带 curYears=当前年，表现为「选看板后什么都没有」）。
            # column_id 是稳定标识，名称仅作 column_id 缺失时的兜底。
            _yrows = dbq('SELECT column_id, board_id, column_name, year FROM board_columns')
            _ymap_id = {}
            for _r in _yrows:
                if _r['column_id']:
                    _ymap_id[_r['column_id']] = _r['year'] or ''
            _ymap_nm = {(r['board_id'], r['column_name']): (r['year'] or '') for r in _yrows}

            def _year_of(_r):
                _y = _ymap_id.get(_r.get('column_id') or '')
                if _y:
                    return _y
                return _ymap_nm.get((_r['board_id'], _r.get('column_name') or ''), '')

            mine = [r for r in mine if _year_of(r) in yset]
    # 状态多选（逗号分隔 = 任一命中）；open = 未完成（非 done 且非 progressing）
    if status:
        _sset = {x.strip() for x in status.split(',') if x.strip()}
        if _sset:
            def _status_hit(r):
                st = r['status']
                if 'done' in _sset and st == 'done':
                    return True
                if 'progressing' in _sset and st == 'progressing':
                    return True
                if 'notstarted' in _sset and st == 'notstarted':
                    return True
                # open = 未完成（非 done/progressing/notstarted；#205o「未开始」独立成态）
                if 'open' in _sset and st not in ('done', 'progressing', 'notstarted'):
                    return True
                return False
            mine = [r for r in mine if _status_hit(r)]
    # T-267i430：人员筛选参数可能是中文姓名（前端），库里存的是**账号**→ 统一归一到账号空间再比
    if owner == OWNER_NONE:
        mine = [r for r in mine if not (r.get('owner') or '').strip()]
    elif owner:
        oaccs = set(_people_split(_p_accs(owner)))
        if len(oaccs) > 1:
            mine = [r for r in mine if (_p_set(r.get('owner') or '') & oaccs)]
        else:
            mine = [r for r in mine if (oaccs & _p_set(r.get('owner') or ''))]
    if cc:
        caccs = set(_people_split(_p_accs(cc)))
        if caccs:
            mine = [r for r in mine if (_p_set(r.get('cc') or '') & caccs)]
    if person:
        pnames = [x.strip() for x in person.split(',') if x.strip()]
        if pnames:
            want_none = OWNER_NONE in pnames
            real = set(_people_split(_p_accs([p for p in pnames if p != OWNER_NONE])))
            def _person_hit(r):
                o = r.get('owner') or ''
                if want_none and not o.strip():
                    return True
                return bool(real & _p_set(o))
            if want_none or real:
                mine = [r for r in mine if _person_hit(r)]
    if column:
        mine = [r for r in mine if (r.get('column_name') or '') == column]
    # 搜索（T-267i195 拆分，用户 2026-12-07）：
    #   q 现在**只匹配事项**（名称/描述）——「搜索板块」由前端按板块名本地过滤，
    #   两者互不影响；col_hit_keys 保留为空集（搜索视图只展示事项命中）。
    col_hit_keys = set()
    if q:
        ql = q.lower()
        mine = [r for r in mine
                if (ql in (r.get('card_name') or '').lower()
                    or ql in (r.get('description') or '').lower())]
        for r in mine:
            r['match_type'] = 'card'
    # 周数维度：可选周数在**应用周数筛选之前**统计 → 勾选某周后其余周仍可选。
    # 2026-11-09 需求3（联动）：统计点移到**全部其他筛选项（含搜索）之后** ——
    # 只有「当前筛选结果下存在事项」的周数才进入候选，无事项的周数不展示。
    # #205p：事项 week_no 可含多周（「;」分隔）→ 候选收集与匹配均按拆分口径
    def _card_weeks(r):
        return {x.strip() for x in str(r.get('week_no') or '').split(';') if x.strip()}
    week_options = sorted({w for r in mine for w in _card_weeks(r)},
                          key=week_sort_key)
    if week:
        wset = {x.strip() for x in week.split(',') if x.strip()}
        if wset:
            mine = [r for r in mine if _card_weeks(r) & wset]   # 任一周命中即入选
    # 到期日期多选（T-191 到期筛选）：事项截止日期（due 前 10 位）命中任一所选日期。
    # 放在 week_options 统计之前 → 周数候选与到期筛选联动（同一口径）。
    if due_dates:
        _dset = {x.strip() for x in due_dates.split(',') if x.strip()}
        if _dset:
            mine = [r for r in mine if (r.get('due') or '').strip()[:10] in _dset]
    return mine, week_options, col_hit_keys


@app.get('/api/cards')
def cards(board_id: Optional[str] = None, status: Optional[str] = None,
          owner: Optional[str] = None, column: Optional[str] = None,
          q: Optional[str] = None, page: int = 1, size: int = 50,
          parent_id: Optional[str] = None, card_id: Optional[str] = None,
          sealed: str = 'hide',
          created_start: Optional[str] = None, created_end: Optional[str] = None,
          cc: Optional[str] = None, week: Optional[str] = None,
          person: Optional[str] = None, years: Optional[str] = None,
          due_dates: Optional[str] = None,
          board_ids: Optional[str] = None,
          username: str = Depends(require_auth), request: Request = None):
    if card_id:
        audit_log(username, client_ip(request), 'view', f'卡片 {card_id}', '查看卡片详情', 'success')
    boards, columns = user_allowed(username)
    # 全量行：子事项计数（sub_count）必须看到所有卡片，不能被筛选条件裁剪
    all_rows = [dict(r) for r in dbq('SELECT * FROM cards WHERE deleted=0')]
    # 子事项计数（全量统计 parent 指向）
    sub_count = defaultdict(int)
    # 注意：父事项与子事项的负责人**各自独立存储**，不做任何关联或继承，
    # 因此这里不汇总子事项负责人（此前 sub_owners 汇总会让父事项行
    # 显示子事项的责任人，违背「父事项负责人单独设置」的语义，已移除）
    # T-267i326（用户 2026-12-10「没有子事项就不要展示三角形按钮」）：
    #   子事项计数只算**当前用户可见**的子项 —— 原来按全量 cards 统计，
    #   子项在不可见看板/板块/封存板块里时计数>0、展开却是「暂无子事项」，箭头成了空按钮。
    _sealed_sub = {(r['board_id'] + '::' + r['column_name'])
                   for r in dbq('SELECT board_id, column_name FROM board_columns WHERE IFNULL(sealed,0)=1')}
    for r in filter_rows(all_rows, boards, columns):
        if r.get('parent_id'):
            if (r['board_id'] + '::' + (r.get('column_name') or '')) in _sealed_sub:
                continue
            sub_count[r['parent_id']] += 1
    # ★ 过滤逻辑抽到 _filter_cards_for_user —— /api/export/xlsx 共用同一套，
    #   保证「页面筛选条件对导出结果生效」（2026-11-04 需求5）
    # T-267i390：**详情（card_id）不看结存筛选** —— 周报工作台/消息跳转必须能进已结存事项
    _sealed_mode = 'show' if card_id else ((sealed or 'hide').strip() or 'hide')
    mine, week_options, col_hit_keys = _filter_cards_for_user(
        username, boards, columns,
        board_id=board_id, board_ids=board_ids, status=status, owner=owner,
        column=column, q=q, created_start=created_start, created_end=created_end,
        cc=cc, week=week, person=person, years=years, due_dates=due_dates,
        card_id=card_id, parent_id=parent_id, level='top', sealed_mode=_sealed_mode)
    total = len(mine)
    # 板块元信息 + 进度统计：基于**全量**过滤结果，不受分页影响，
    # 否则板块进度条上的「已完成/总数」会与实际列出的事项对不上
    ccnt, dcnt = defaultdict(int), defaultdict(int)
    for r in mine:
        k = col_key(r['board_id'], r['column_name'])
        ccnt[k] += 1
        if r['status'] == 'done':
            dcnt[k] += 1
    counts = {k: (ccnt[k], dcnt[k]) for k in ccnt}
    _vc_ids = None
    if not board_id and board_ids:
        _vc_ids = {x.strip() for x in board_ids.split(',') if x.strip()}
    cols_meta = visible_columns(username, boards, columns, board_id, counts, board_ids=_vc_ids,
                                sealed_mode=_sealed_mode)   # T-267i390：三态随筛选下发
    if column:
        cols_meta = [c for c in cols_meta if c['column_name'] == column]
    # 徽标 n/N 全量板块清单（T-212-ter-4）：cols_meta 受 curBoards 裁剪——未选中看板
    # 无判定数据，架构/看板徽标的 n 无法联动筛选。额外下发**全量可见板块**（不带
    # 看板过滤，仅供徽标统计；内容区渲染仍用裁剪后的 cols_meta，行为不变）。
    all_cols_meta = visible_columns(username, boards, columns, None, None, sealed_mode=_sealed_mode)
    # 板块命中清单（供前端把该板块的事项归到一起展示）
    col_hits = [c for c in cols_meta if c['col_key'] in col_hit_keys] if q else []
    start = (page - 1) * size
    page_rows = mine[start:start + size]
    st = subtask_stats([r['card_id'] for r in page_rows])
    out = []
    for r in page_rows:
        d = card_dict(r)
        d['locked_by'] = lock_mgr.who(r['card_id'])
        d['locked_by_name'] = lock_mgr.who_name(r['card_id'])   # 显示用姓名（空回退账号）
        d['subtask_done'] = st.get(r['card_id'], {}).get('done', 0)
        d['subtask_total'] = st.get(r['card_id'], {}).get('total', 0)
        d['sub_count'] = sub_count.get(r['card_id'], 0)
        # T-267i385（用户 2026-12-11）：详情页要显示【小组】——单卡查询时下发（跟随/固化由
        #   `_wk_row_group_node` 统一处理：已完成走快照，未完成跟随最新绑定）
        if card_id:
            _gn = _wk_row_group_node(r['board_id'], r.get('column_id'), r['card_id'], username)
            d['group_node_id'] = int(_gn or 0)
            d['group_name'] = _wk_node_name(_gn) if _gn else ''
            d['group_locked'] = bool(r.get('snap_json'))
        out.append(d)
    return {'total': total, 'page': page, 'size': size, 'cards': out,
            'columns': cols_meta, 'column_hits': col_hits, 'q': q,
            'all_columns': all_cols_meta,   # 徽标 n/N 全量板块清单（T-212-ter-4）
            'weeks': week_options}

# ---------------- API：板块（新建 / 编辑 / 置顶）----------------
def _weeks_between(begin: str, due: str) -> str:
    """按开始～截止日期**自动回填周数**（ISO 周，多周用 ; 分隔）。

    与前端「自动回填周数」同口径：逐日取样、连续相同周只记一次，上限 80 周防脏数据。
    """
    import datetime as _dt

    def _d(x):
        try:
            return _dt.date.fromisoformat(str(x or '')[:10])
        except Exception:
            return None

    b, e = _d(begin), _d(due)
    if not b and not e:
        return ''
    b, e = (b or e), (e or b)
    if b > e:
        b = e
    out, cur = [], b
    while cur <= e and len(out) < 80:
        y, w, _ = cur.isocalendar()
        lb = '%d年第%d周' % (y, w)
        if not out or out[-1] != lb:
            out.append(lb)
        cur += _dt.timedelta(days=1)
    return ';'.join(out)


class ColumnCreate(BaseModel):
    board_id: str
    column_name: str
    created_at: str = ''     # 创建日期（必填，允许 YYYY-MM-DD 或含时分秒）
    # T-267i141：板块开始时间（必填，缺省回退创建日期）/ 周数（自动回填，可覆盖）
    begin_date: str = ''
    week_no: str = ''
    nature: str = '日常'      # 性质：日常 / 专项
    # 板块类别（T-209 2026-11-24）：必选；留空 = 取维度配置的第一个可见类别
    category: str = ''
    year: str = ''           # 归属年份（如 2026）
    # 板块参与人（2026-11-03）：账号列表（逗号分隔）。
    # 参与人 = 可修改该板块的**可见内容**，但无增删与指派权（见 perm.py）。
    participants: str = ''
    # 板块负责人（2026-11-04）：指定权 = 架构负责人及以上（与编辑板块同口径）。
    owner: str = ''
    # 板块「完成情况」（2026-11-04 需求3）：open / progressing / done
    # ⚠️ 与进度条（done/total 自动统计）**互不冲突**：
    #    进度条是统计口径，本字段是**板块负责人对整体完成度的声明**。
    completion: str = 'progressing'   # #205n：新建板块默认「进行中」
    # 板块描述（2026-11-09 #93）：可选说明文字，板块标题 tooltip 展示
    description: str = ''
    # 板块截止日期（T-0188 倒计时）：YYYY-MM-DD，空 = 未设置
    due_date: str = ''


class ColumnUpdate(BaseModel):
    col_key: str             # 原 col_key（定位板块用）
    begin_date: str = ''     # T-267i141：开始时间（'' = 不传，前端必传）
    week_no: str = ''        # 周数（'' = 按开始～截止自动回填）
    board_id: str = ''       # 所属看板（板块尚未登记时用于定位）
    column_name: str = ''    # 新名称
    created_at: str = ''     # 创建日期
    nature: str = ''         # 性质
    category: str = ''       # 类别（T-209：留空 = 沿用原值，与 nature 同语义）
    year: str = ''           # 归属年份
    owner: str = ''          # 板块负责人账号（'' = 不改；'__CLEAR__' = 清除）
    # 板块「完成情况」（2026-11-04 需求3）：open / progressing / done
    # None = 不改；非 None = 覆盖。
    # ⚠️ 只有**该板块负责人本人或管理员**能改（其他成员提交会被 403 拒绝）。
    completion: Optional[str] = None
    # 板块参与人（2026-11-03）：账号列表。
    # ⚠️ 语义与 owner 不同：**None = 不改**（不传该字段）；
    #    传空串 = 清空参与人；传列表 = 覆盖。
    participants: str = None
    # 板块描述（2026-11-09 #93）：None = 不改；传值 = 覆盖（空串 = 清空）
    description: Optional[str] = None
    # 板块截止日期（T-0188 倒计时）：None = 不改；传值 = 覆盖（空串 = 清空）
    due_date: Optional[str] = None
    # ⚠️ owner 语义（2026-11-02）：板块负责人 = 该板块的**管理权**，
    #    在【板块编辑】弹窗里配置；不影响板块可见性（可见性由架构绑定决定）。
    #    仅管理员可改负责人本身；板块负责人（editor）改其他字段不受此限。


class ColumnPinReq(BaseModel):
    col_key: str
    pinned: bool = False


def _norm_year(v):
    """归属年份：留空允许（历史板块），非空必须是 4 位数字"""
    y = (v or '').strip()
    if y and not re.match(r'^\d{4}$', y):
        raise HTTPException(400, '归属年份应为 4 位数字，如 2026')
    return y


def _norm_due_date(v):
    """板块截止日期（T-0188 倒计时）：留空允许；非空必须 YYYY-MM-DD"""
    d = (v or '').strip()[:10]
    if d and not re.match(r'^\d{4}-\d{2}-\d{2}$', d):
        raise HTTPException(400, '截止日期格式应为 YYYY-MM-DD')
    return d


class PinReq(BaseModel):
    """事项置顶请求（板块置顶另用 ColumnPinReq，需要带 col_key）"""
    pinned: bool = False


@app.post('/api/columns')
async def create_column(req: ColumnCreate, username: str = Depends(require_writer), request: Request = None):
    """新建板块：创建日期必填（默认当天），创建人取当前登录用户（前端锁定，服务端也强制）

    ⚠️ **归属年份在板块层绑定，且是单值必填**（年份已从看板层下沉到这里）：
    每个板块绑定唯一归属年份；未填时默认取创建年份。
    """
    # T-267i102：字数限制（前后端同源）
    text_check_field('column_name', req.column_name)
    text_check_field('column_desc', req.description)
    text_check_field('column_year', req.year)
    name = (req.column_name or '').strip()
    if not name:
        raise HTTPException(400, '板块名称不能为空')
    if not req.board_id:
        raise HTTPException(400, '请选择所属看板')
    # T-267i395：合法值取自【维度配置】字典（含隐藏项 —— 已写入数据仍可原样保存）
    _natures = _col_natures()
    if req.nature not in _natures:
        raise HTTPException(400, '性质只能是：%s' % '、'.join(_natures))
    # 类别（T-209）：必选维度，未传取默认「年度重点工作」
    _cats = _col_categories()
    category = (req.category or '').strip() or _col_default_category()
    if category not in _cats:
        raise HTTPException(400, '类别只能是：%s' % '、'.join(_cats))
    created = (req.created_at or '').strip()
    if not created:
        # 创建日期为必填项：前端日期选择器已默认预填当天，服务端同样强制校验，
        # 避免绕过前端直接调接口时产生无日期的板块
        raise HTTPException(400, '创建日期为必填项')
    if not re.match(r'^\d{4}-\d{2}-\d{2}', created):
        raise HTTPException(400, '创建日期格式应为 YYYY-MM-DD')
    if not dbq('SELECT board_id FROM boards WHERE board_id=?', (req.board_id,)):
        raise HTTPException(404, '所属看板不存在')
    # 分级权限（2026-11-02）：新增板块 = 看板负责人及以上（架构负责人继承）
    # ⚠️ **权限内核先于可见性校验**（与 update_card 同款理由）：
    #    可见性 403 会掩盖分级权限的真实原因，错误体就不统一了。
    perm_check(username, perm_chain(board_id=req.board_id), OP_CREATE, LV_BOARD_OWNER,
               'board:' + req.board_id, min_level=LV_BOARD_OWNER)
    # 看板必须存在且对当前用户可见
    boards, _cols = user_allowed(username)
    if boards is not None and req.board_id not in boards:
        raise HTTPException(403, '无权在该看板下新建板块')
    key = col_key(req.board_id, name)
    if dbq('SELECT col_key FROM board_columns WHERE col_key=?', (key,)):
        raise HTTPException(409, '该看板下已存在同名板块')
    year = _norm_year(req.year) or created[:4]   # 归属年份：单值必填，未填默认取创建年份
    # 板块负责人（T-0185 修订）：指定权 = **看板负责人及以上**（上级权逐层下放：
    # 架构负责人指派看板负责人 → 看板负责人指派板块负责人；原「架构负责人及以上」
    # 挡住了看板负责人 —— 与 /api/me 的 can_assign_owner 能力位同口径）。未传 = 不指定
    # T-260（用户立规）：板块负责人为必填项，放空不给保存
    if not (req.owner or '').strip():
        raise HTTPException(400, '板块负责人为必填项，请新建板块时指定负责人')
    new_owner = ''
    if (req.owner or '').strip():
        perm_check(username, perm_chain(board_id=req.board_id), OP_ASSIGN_OWNER, LV_BOARD_OWNER,
                   'board:' + req.board_id, min_level=LV_BOARD_OWNER)
        new_owner = _norm_acl_owner(req.owner)
    # ⚠️ 参与人此前**模型有字段但 create 没落库**（静默丢弃）—— 一并补上
    parts = _norm_acl_participants(req.participants) if (req.participants or '').strip() else ''
    # 范围剔除（2026-11-17 用户要求）：板块负责人/参与人候选 = 上级看板负责人+参与人
    _col_allowed = _column_allowed_accounts(req.board_id, username)
    _removed_col_create = []
    if _col_allowed is not None:
        if new_owner and new_owner not in _col_allowed:
            _removed_col_create.append(new_owner)
            new_owner = ''
        _kept_p, _rm_p = _filter_acl_accounts([x for x in parts.split(',') if x.strip()], _col_allowed)
        _removed_col_create += _rm_p
        parts = ','.join(_kept_p)
    # T-267i154：板块负责人必须与看板负责人属于同一小组（创建时负责人必填 → 硬校验）
    if new_owner:
        _grp_err = _column_owner_reject_error(req.board_id, new_owner)
        if _grp_err:
            raise HTTPException(400, _grp_err)
    # T-267i163：成为负责人自动从参与人除名（静默，不提示）
    new_owner, parts = _excl_owner_pair(new_owner, parts, ',')
    new_cid = 'COL' + str(int(time.time() * 1000))
    # 新建板块的完成情况（2026-11-04 需求3）：创建者声明，默认「进行中」（#205n）
    new_completion = (req.completion or '').strip() or 'progressing'
    if new_completion not in COLUMN_COMPLETIONS:
        raise HTTPException(400, '完成情况只能是「未开始」「未完成」「进行中」或「已完成」')
    # T-267i141：开始时间 / 截止时间必填；周数按开始～截止自动回填（前端传了就归一采用）
    _begin = (req.begin_date or '').strip()[:10] or (created or '').strip()[:10]
    if not _begin:
        raise HTTPException(400, '开始时间为必填项')
    _due = _norm_due_date(req.due_date)
    if not _due:
        raise HTTPException(400, '截止时间为必填项')
    # T-267i163b：周数统一走 _norm_weeks（兼容前端「、」分隔 + 去重升序），不再只拆 ';'
    _week = _norm_weeks(req.week_no) or _weeks_between(_begin, _due)
    dbe('INSERT INTO board_columns (col_key, column_id, board_id, column_name, created_at, creator, nature, category, year, pinned, owner, participants, completion, description, due_date, begin_date, week_no)'
        ' VALUES (?,?,?,?,?,?,?,?,?,0,?,?,?,?,?,?,?)',
        (key, new_cid, req.board_id, name, created, username, req.nature, category, year, new_owner, parts, new_completion,
         (req.description or '').strip(), _due, _begin, _week))
    # T-191j 结算：新建板块即「已完成」且带截止日期 → 直接结算一次
    if new_completion == 'done':
        dbe('UPDATE board_columns SET overdue_days=? WHERE col_key=?',
            (_settle_days(_norm_due_date(req.due_date)), key))
    log_action('__column__', username, 'create', f'新建板块 {name}')
    audit_log(username, client_ip(request), 'create', f'板块 {name}',
              f'新建板块：{name}（看板 {req.board_id}，性质 {req.nature}，类别 {category}，归属年份 {year}，创建日期 {created}）', 'success')
    await ws_mgr.broadcast({'type': 'card_update', 'card_id': '*', 'by': username})
    return {'ok': True, 'col_key': key, 'column_id': new_cid, 'column_name': name,
            'created_at': created, 'creator': username, 'nature': req.nature, 'category': category,
            'year': year, 'pinned': 0, 'owner': new_owner, 'participants': parts,
            'removed': _account_names(_removed_col_create)}


@app.put('/api/columns')
async def update_column(req: ColumnUpdate, username: str = Depends(require_writer), request: Request = None):
    """编辑板块：名称 / 归属年份 / 创建日期 / 性质。

    板块尚未登记（历史数据没有 board_columns 行）时按「登记」处理，补一条元信息。
    改名会同步该看板下该板块所有事项的 column_name —— col_key = board_id::column_name，
    改名等于换 key，事项的 column_name 不跟着改就会掉出板块。
    """
    # T-267i102：字数限制（前后端同源；放在认锁之前，避免校验失败还占着锁）
    text_check_field('column_name', req.column_name)
    text_check_field('column_desc', req.description)
    text_check_field('column_year', req.year)
    # 编辑锁（2026-11-12）：板块编辑弹窗开锁，key = column:<col_key>
    # ⚠️ 认锁后所有校验/写库都在 try 内，finally 统一释放 —— 此前校验抛异常
    #    （400/403/404/409）会跳过末尾释放，锁泄漏到超时（T-0188 测试暴露）。
    _lk = 'column:' + (req.col_key or '')
    _fresh = _lock_oneshot(_lk, username, '板块', '编辑')
    try:
        return await _update_column_locked(req, username, request)
    finally:
        if _fresh:
            _lock_release(_lk, username)


async def _update_column_locked(req: ColumnUpdate, username: str, request=None):
    row = dbq('SELECT * FROM board_columns WHERE col_key=?', (req.col_key,))
    old = dict(row[0]) if row else None
    if old:
        # T-213 结存板块冻结：不可编辑（先在【结存】弹窗取消勾选解封）
        if old.get('sealed'):
            raise HTTPException(403, '该板块已结存（不可编辑）；如需操作请先在【结存】中取消勾选解封')
        board_id = old['board_id']
        old_name = old['column_name']
    else:
        board_id = (req.board_id or '').strip()
        old_name = ''
        if not board_id:
            raise HTTPException(400, '板块不存在，且未指定所属看板')
    name = (req.column_name or '').strip() or old_name
    if not name:
        raise HTTPException(400, '板块名称不能为空')
    # 分级权限（2026-11-02）：修改板块 = 板块负责人及以上（看板/架构负责人继承）
    # ⚠️ 权限内核先于可见性校验（原因见 update_card 的同款说明）
    perm_check(username, perm_chain(board_id=board_id, column_id=(old['column_id'] if old else '')),
               OP_UPDATE, LV_COLUMN_OWNER, 'column:' + (req.col_key or ''))
    # 权限：看板可见性校验
    boards, _cols = user_allowed(username)
    if boards is not None and board_id not in boards:
        raise HTTPException(403, '无权编辑该板块')
    # 负责人字段（T-0185 修订）：指定权 = **看板负责人及以上**（上级权逐层下放，
    # 原「架构负责人及以上」挡住了看板负责人 —— 与 /api/me 能力位同口径）。
    owner_val = (req.owner or '').strip()
    new_owner = None
    _eff_owner = None            # T-267i163：本次请求生效后的负责人（供参与人清洗用）
    _removed_col_owner = []      # 范围剔除（2026-11-17）：池外负责人/参与人除名名单
    _removed_col_parts = []
    if owner_val:
        perm_check(username, perm_chain(board_id=board_id, column_id=(old['column_id'] if old else '')),
                   OP_ASSIGN_OWNER, LV_BOARD_OWNER, 'column:' + (req.col_key or ''),
                   min_level=LV_BOARD_OWNER)
        new_owner = _norm_acl_owner('' if owner_val == '__CLEAR__' else owner_val)
    nature = (req.nature or '').strip() or (old['nature'] if old else '日常')
    _natures = _col_natures()   # T-267i395：取自维度配置
    # 维度选项被删除后，存量板块仍可原样保存（不因字典变化而无法编辑其它字段）
    if nature not in _natures and not (old and nature == (old['nature'] or '')):
        raise HTTPException(400, '性质只能是：%s' % '、'.join(_natures))
    # 类别（T-209）：留空 = 沿用原值（未登记板块回退默认），与 nature 同语义
    _cats = _col_categories()
    category = (req.category or '').strip() or (old['category'] if old else '') or _col_default_category()
    if category not in _cats and not (old and category == (old['category'] or '')):
        raise HTTPException(400, '类别只能是：%s' % '、'.join(_cats))
    # ---- 板块「完成情况」（2026-11-04 需求3）----
    # 2026-11-13（用户裁决「按体系来，不搞特殊」）：完成情况跟随板块编辑权限
    # —— 入口上方 perm_check(OP_UPDATE, LV_COLUMN_OWNER) 已把关（板块负责人及以上，
    #    看板/架构负责人经继承放行），不再单独收窄到「板块负责人本人」。
    # T-191i 状态联动：板块设为「已完成」的前置条件 = 板块下**所有事项**（含子事项）均已完成。
    # 放在改名/搬移之前判定（此时 cards 还挂在旧 column_name 下）。
    new_completion = None
    if req.completion is not None:
        cv = (req.completion or '').strip() or 'open'
        if cv not in COLUMN_COMPLETIONS:
            raise HTTPException(400, '完成情况只能是「未开始」「未完成」「进行中」或「已完成」')
        new_completion = cv
        if new_completion == 'done' and old:
            _bid = old['board_id'] if 'board_id' in old.keys() else (req.board_id or '')
            _undone = dbq("SELECT COUNT(*) AS c FROM cards WHERE board_id=? AND column_name=?"
                          " AND deleted=0 AND status<>'done'", (_bid, old['column_name']))
            if _undone[0]['c'] > 0:
                raise HTTPException(400, f'该板块下还有 {_undone[0]["c"]} 个事项未完成，无法设置为「已完成」；'
                                         f'请先将全部事项（含子事项）完成后再调整板块完成情况')
    year = _norm_year(req.year)
    created = (req.created_at or '').strip() or (old['created_at'] if old else '')
    if not created:
        created = time.strftime('%Y-%m-%d %H:%M:%S')
    year = year or created[:4]   # 归属年份默认取创建年份
    new_key = col_key(board_id, name)
    if new_key != req.col_key and dbq('SELECT col_key FROM board_columns WHERE col_key=?', (new_key,)):
        raise HTTPException(409, '该看板下已存在同名板块')
    # 改名：同步该板块下所有事项的 column_name
    if old and name != old_name:
        dbe('UPDATE cards SET column_name=? WHERE board_id=? AND column_name=? AND deleted=0',
            (name, board_id, old_name))
        # 板块评论/操作记录挂在 col_key 上（T-0188；操作记录 2026-11-13）
        # —— 改名换 key 必须随迁，否则数据失联
        dbe('UPDATE column_comments SET col_key=? WHERE col_key=?', (new_key, req.col_key))
        dbe('UPDATE column_actions SET col_key=? WHERE col_key=?', (new_key, req.col_key))
    # T-267i382：板块完成 → 锁定基本信息；撤销完成 → 解锁
    if new_completion is not None and old:
        _old_comp = (old['completion'] if 'completion' in old.keys() else '') or ''
        if new_completion == 'done' and _old_comp != 'done':
            _snap_lock_column(board_id, old['column_id'], username)
        elif new_completion != 'done' and _old_comp == 'done':
            _snap_unlock_column(board_id, old['column_id'], username)
    if old:
        if new_owner is not None:
            # 范围剔除（2026-11-17）：板块负责人候选 = 上级看板 ACL（继承链），
            # 池外直接除名为空（响应带回 removed）
            _allowed_col = _column_allowed_accounts(board_id, username)
            if new_owner and _allowed_col is not None and new_owner not in _allowed_col:
                _removed_col_owner.append(new_owner)
                new_owner = ''
            # T-267i154：板块负责人必须与看板负责人同组（仅当负责人**实际变更**时校验 ——
            # 存量违规板块改名称/描述等字段不被历史配置卡死，规则从下一次显式改派生效）
            if new_owner != ((old['owner'] if old else '') or ''):
                # T-267i332：板块负责人改派 = 部门长专属（管理员除外）
                if not _can_set_column_owner(username, board_id):
                    raise HTTPException(403, '板块负责人只能由本部门长设定（管理员除外），如需调整请联系部门长')
            if new_owner and new_owner != ((old['owner'] if old else '') or ''):
                _grp_err = _column_owner_reject_error(board_id, new_owner)
                if _grp_err:
                    raise HTTPException(400, _grp_err)
            # T-267i163：负责人变更 → 同步从参与人除名（静默执行，不提示）
            _cur_parts = ((old['participants'] if old and 'participants' in old.keys() else '') or '')
            new_owner, _cur_parts = _excl_owner_pair(new_owner, _cur_parts, ',')
            dbe('UPDATE board_columns SET owner=?, participants=? WHERE col_key=?',
                (new_owner, _cur_parts, req.col_key))
            _eff_owner = new_owner
        if new_completion is not None:
            dbe('UPDATE board_columns SET completion=? WHERE col_key=?', (new_completion, req.col_key))
        # 板块参与人（2026-11-03）：None = 不改；传值 = 覆盖（空串 = 清空）
        if req.participants is not None:
            # ⚠️ 指派参与人是**上级权限**（板块负责人及以上）——
            #    与 owner 不同，owner 仅管理员可改。
            perm_check(username, perm_chain(board_id=board_id, column_id=old['column_id']),
                       OP_ASSIGN_PARTICIPANT, LV_COLUMN_OWNER, 'column:' + req.col_key,
                       min_level=LV_COLUMN_OWNER)
            _parts_norm = _norm_acl_participants(req.participants)
            # 范围剔除（2026-11-17）：候选 = 上级看板 ACL，池外直接除名
            _allowed_col2 = _column_allowed_accounts(board_id, username)
            _kept_parts, _rm = _filter_acl_accounts(_parts_norm.split(','), _allowed_col2)
            _removed_col_parts += _rm
            _parts_norm = ','.join(_kept_parts)
            # T-267i163：参与人不得包含当前负责人（静默除名）——
            # 本次请求可能刚改过负责人 → 用 _eff_owner（未改则用库里原值）
            _cur_ow = _eff_owner if _eff_owner is not None else ((old['owner'] if old else '') or '')
            _parts_norm = _excl_owner_from_parts(_cur_ow, _parts_norm, ',')
            dbe('UPDATE board_columns SET participants=? WHERE col_key=?',
                (_parts_norm, req.col_key))
        # T-267i141：开始/截止必填（不传则沿用原值，原值也空 → 400）；周数自动回填
        _u_begin = (req.begin_date or '').strip()[:10] \
            or ((old['begin_date'] if old and 'begin_date' in old.keys() else '') or '')[:10] \
            or (created or '').strip()[:10]
        _u_due = _norm_due_date(req.due_date) if req.due_date is not None \
            else ((old['due_date'] if old and 'due_date' in old.keys() else '') or '')
        if not _u_begin:
            raise HTTPException(400, '开始时间为必填项')
        if not _u_due:
            raise HTTPException(400, '截止时间为必填项')
        # T-267i206b：周数统一走 _norm_weeks（兼容前端「、」分隔；只读输入框就是「、」连接）
        #   原实现只按 ';' 拆 → 「第41周、第42周…」整串存进 week_no（C08 审计实测踩中）
        _u_week = _norm_weeks(req.week_no) \
            or _weeks_between(_u_begin, _u_due)
        dbe('UPDATE board_columns SET col_key=?, column_name=?, year=?, created_at=?, nature=?, category=?, description=?, due_date=?, begin_date=?, week_no=? WHERE col_key=?',
            (new_key, name, year, created, nature, category,
             (req.description if req.description is not None else (old['description'] if old and 'description' in old.keys() else '')) or '',
             _u_due, _u_begin, _u_week,
             req.col_key))
        # T-191j 结算：板块完成情况为「已完成」时结算逾期天数（转入 done、
        # 或 done 状态下改截止日期 → 重算）。离开 done 不写（旧结算值留档）。
        _final_comp = new_completion if new_completion is not None \
            else ((old['completion'] if old and 'completion' in old.keys() else '') or 'open')
        if _final_comp == 'done':
            _final_due = _norm_due_date(req.due_date) if req.due_date is not None \
                else ((old['due_date'] if old and 'due_date' in old.keys() else '') or '')
            dbe('UPDATE board_columns SET overdue_days=? WHERE col_key=?',
                (_settle_days(_final_due), new_key))
    else:
        # T-267i154：首次登记时设置负责人 → 同组硬校验（存量板块补登记同理）
        if new_owner:
            _grp_err = _column_owner_reject_error(board_id, new_owner)
            if _grp_err:
                raise HTTPException(400, _grp_err)
        new_cid = 'COL' + str(int(time.time() * 1000))
        parts = _norm_acl_participants(req.participants) if req.participants else ''
        # #205t（2026-11-18）：首次登记同样落 #205n 默认「进行中」（表默认是 'open'）
        # T-267i163：负责人自动从参与人除名（静默）
        new_owner, parts = _excl_owner_pair(new_owner or '', parts, ',')
        dbe('INSERT INTO board_columns (col_key, column_id, board_id, column_name, created_at, creator, nature, category, year, pinned, owner, participants, description, completion)'
            ' VALUES (?,?,?,?,?,?,?,?,?,0,?,?,?,?)',
            (new_key, new_cid, board_id, name, created, username, nature, category, year, new_owner, parts,
             (req.description or '').strip(), 'progressing'))
    log_action('__column__', username, 'update', f'编辑板块 {name}')
    # 板块操作记录（2026-11-13）：创建 / 编辑都落 col_key 流水（板块浏览界面「操作记录」）
    log_column_action(new_key, username, 'update' if old else 'create',
                      f'{"编辑板块" if old else "新建板块"}：{name}')
    audit_log(username, client_ip(request), 'update', f'板块 {name}',
              f'编辑板块：{name}（归属年份 {year or "未填"}，性质 {nature}，类别 {category}）', 'success')
    await ws_mgr.broadcast({'type': 'card_update', 'card_id': '*', 'by': username})
    # 板块变更实时信号（2026-11-13）：开着板块预览的客户端据此刷新评论/待办/操作记录；
    # 改名换 key 时带 prev_col_key → 预览跟随新 key（否则旧 key 查询失联）
    await _ws_column_change(new_key, username,
                            prev_col_key=(req.col_key if (old and req.col_key != new_key) else ''))
    return {'ok': True, 'col_key': new_key, 'column_name': name, 'year': year,
            'nature': nature, 'category': category, 'created_at': created,
            'owner': (new_owner if new_owner is not None else (old['owner'] if old else '')),
            'removed': _account_names(_removed_col_owner + _removed_col_parts)}


@app.post('/api/columns/pin')
async def pin_column(req: ColumnPinReq, username: str = Depends(require_writer), request: Request = None):
    """板块置顶/取消置顶（作用域：所在看板内部）"""
    row = dbq('SELECT * FROM board_columns WHERE col_key=?', (req.col_key,))
    if not row:
        raise HTTPException(404, '板块不存在')
    boards, _cols = user_allowed(username)
    if boards is not None and row[0]['board_id'] not in boards:
        raise HTTPException(403, '无权操作该板块')
    # 分级权限（2026-11-02）：置顶 = 修改板块（板块负责人及以上）
    perm_check(username, perm_chain(board_id=row[0]['board_id'], column_id=row[0]['column_id']),
               OP_UPDATE, LV_COLUMN_OWNER, 'column:' + req.col_key)
    val = 1 if req.pinned else 0
    dbe('UPDATE board_columns SET pinned=? WHERE col_key=?', (val, req.col_key))
    log_action('__column__', username, 'pin', f'{"置顶" if val else "取消置顶"}板块 {row[0]["column_name"]}')
    log_column_action(req.col_key, username, 'pin',
                      f'{"置顶" if val else "取消置顶"}板块 {row[0]["column_name"]}')
    audit_log(username, client_ip(request), 'update', f'板块 {row[0]["column_name"]}',
              f'{"置顶" if val else "取消置顶"}板块：{row[0]["column_name"]}', 'success')
    await ws_mgr.broadcast({'type': 'card_update', 'card_id': '*', 'by': username})
    return {'ok': True, 'col_key': req.col_key, 'pinned': val}


# ---------------- 板块评论 / 板块待办（T-0188：板块浏览界面的两个功能模块） ----------------
# 口径对齐事项侧：评论 = 可见即可评（require_auth + 板块可见）；待办增删改 = 编辑权
# （require_writer + 板块可见 + 板块未被他人锁定 —— 与事项子事项的锁约束同思路，
#   但只做 who 检查不认锁：浏览界面不持锁，待办是轻量清单不应抢占编辑锁）。

def _column_for_access(col_key: str, username: str):
    """板块可见性校验（评论/待办的读写准入）：板块不存在 404，看板不可见 403。
    返回板块行供后续使用。"""
    row = dbq('SELECT * FROM board_columns WHERE col_key=?', (col_key or '',))
    if not row:
        raise HTTPException(404, '板块不存在')
    boards, cols = user_allowed(username)
    if boards is not None and row[0]['board_id'] not in boards:
        raise HTTPException(403, '无权访问该板块')
    if cols is not None:
        allowed = cols.get(row[0]['board_id'])
        if allowed is not None and row[0]['column_id'] not in allowed:
            raise HTTPException(403, '无权访问该板块')
    return row[0]


def log_column_action(col_key, username, action, detail=''):
    """板块操作记录（2026-11-13）：板块浏览界面「操作记录」的数据源，
    口径与事项侧 log_action/actions 表一致（col_key 对应 card_id）。
    板块刚被删除等场景下表仍可写（col_key 留档）；数据库异常静默跳过不堵主流程。"""
    try:
        dbe('INSERT INTO column_actions (col_key, username, action, detail) VALUES (?,?,?,?)',
            (col_key or '', username, action, detail or ''))
    except Exception:
        pass


async def _ws_column_change(col_key: str, username: str, prev_col_key: str = ''):
    """板块变更实时信号（2026-11-13）：评论/待办/板块编辑后广播给**可见该看板**的在线用户，
    开着板块预览的客户端据此刷新评论/待办/操作记录（T-204d「操作记录更新不及时」修复）。
    本机操作前端会显式刷新，再收到广播亦只是幂等重拉；板块已删除时 board_id 为空 → 不过滤。"""
    row = dbq('SELECT board_id FROM board_columns WHERE col_key=?', (col_key,))
    await ws_mgr.broadcast({'type': 'column_change', 'col_key': col_key,
                            'board_id': row[0]['board_id'] if row else '',
                            'prev_col_key': prev_col_key or '', 'by': username})


class ColumnCommentReq(BaseModel):
    col_key: str
    content: str
    mentions: list[str] = []      # 被 @ 的成员姓名列表（与事项评论同口径，2026-11-13）


@app.get('/api/columns/comments')
def column_comments_list(col_key: str, username: str = Depends(require_auth)):
    _column_for_access(col_key, username)
    rows = dbq('SELECT id, col_key, username, content, mentions, created_at FROM column_comments'
               ' WHERE col_key=? ORDER BY id DESC LIMIT 200', (col_key,))
    return {'comments': [dict(r) for r in rows]}


def _column_mention_pool(col_key: str, username: str):
    """板块评论 @ 候选池（2026-11-13）：与事项评论同口径 ——
    ① 对板块所属看板有架构内可见路径（user_allowed(arch_only=True)，#77 口径）；
    ② 对当前用户可见（_visible_member_accounts）。
    管理员超管可见性不计入（与事项侧一致）。"""
    row = _column_for_access(col_key, username)
    return sorted(_mention_pool_names_for_board(row['board_id'], username))


@app.get('/api/columns/mention_pool')
def column_mention_pool(col_key: str, username: str = Depends(require_auth)):
    """板块评论 @ 候选池：对所属看板有可见路径 **且** 对当前用户可见的成员姓名。"""
    return {'names': _column_mention_pool(col_key, username)}


@app.post('/api/columns/comments')
async def add_column_comment(req: ColumnCommentReq, username: str = Depends(require_auth),
                             request: Request = None):
    """板块评论：可见即可评（与 T-013d「可见即可评论」口径一致）；
    @ 提及（2026-11-13）：与事项评论同款 —— 候选池校验（防绕过前端直调 API）
    + 为被提及成员投递消息。"""
    _column_for_access(req.col_key, username)
    content = (req.content or '').strip()
    # T-267i102：原为硬编码 [:2000] 静默截断（用户配了上限也不听）→ 改为按配置校验
    text_check_field('column_comment', content)
    if not content:
        raise HTTPException(400, '评论内容不能为空')
    # @ 提及：mentions 是被提及的成员姓名列表（与 owner 字段同口径），去重且保序
    seen = set(); ms = []
    for m in (req.mentions or []):
        m = (m or '').strip()
        if m and m not in seen:
            seen.add(m); ms.append(m)
    # @ 提及权限校验：候选池 = 看板可见 ∩ 对当前用户可见，
    # 池外成员（含对当前用户不可见者）拒绝被 @ —— 防止绕过前端直调 API。
    if ms:
        _pool = set(_column_mention_pool(req.col_key, username))
        _bad = [m for m in ms if m not in _pool]
        if _bad:
            raise HTTPException(403, '以下成员对您不可见，无法@：' + '、'.join(_bad))
    dbe('INSERT INTO column_comments (col_key, username, content, mentions) VALUES (?,?,?,?)',
        (req.col_key, username, content, ';'.join(ms)))
    log_column_action(req.col_key, username, 'comment', content[:200])
    audit_log(username, client_ip(request), 'comment', f'板块 {req.col_key}',
              '发表板块评论', 'success')
    # 为每个被提及的成员投递一条消息（收件人 = 成员对应的登录账号；
    # 板块没有事项跳转 → card_id 留空，消息正文自带板块名上下文）
    if ms:
        crow = dbq('SELECT column_name FROM board_columns WHERE col_key=?', (req.col_key,))
        cname = crow[0]['column_name'] if crow else req.col_key
        _pop = 1 if _is_senior_sender(username) else 0   # T-267i244：上级的 @ 需弹窗
        for m in ms:
            recv = _mention_receiver(m)
            if not recv or recv == username:
                continue   # 不给自己发消息
            dbe('INSERT INTO messages (receiver, sender, card_id, kind, content, need_popup) VALUES (?,?,?,?,?,?)',
                (recv, username, '', 'mention',
                 f'在板块「{cname}」的评论中提及了你：{content[:160]}', _pop))
    await ws_mgr.broadcast({'type': 'comment', 'card_id': 'column:' + req.col_key,
        'by': username}, exclude=username)
    # 板块变更信号（2026-11-13）：开着预览的客户端刷新评论/待办/操作记录（含广播者自身——
    # 前端显式刷新 + 广播重拉幂等，双保险）
    await _ws_column_change(req.col_key, username)
    return {'ok': True}


@app.get('/api/columns/actions')
def get_column_actions(col_key: str, username: str = Depends(require_auth)):
    """板块操作记录（2026-11-13）：复刻事项 /api/cards/{card_id}/actions ——
    可见即可查，按时间倒序返回最近 30 条。"""
    _column_for_access(col_key, username)
    rows = dbq('SELECT username, action, detail, created_at FROM column_actions'
               ' WHERE col_key=? ORDER BY id DESC LIMIT 30', (col_key or '',))
    return {'actions': [dict(r) for r in rows]}


@app.delete('/api/columns/{col_key:path}')
async def delete_column(col_key: str, username: str = Depends(require_writer), request: Request = None):
    """删除单个板块（#158 批量删除的执行单元）。

    连带清理：板块下全部事项与子事项**软删**（deleted=1，可用全局备份恢复找回）、
    子事项清单行、板块元信息行、板块评论/待办。
    权限（T-0190 用户口径）= **板块负责人及以上**（板块负责人 / 看板负责人 /
    架构负责人 / 管理员；逐列校验，批量场景下无权限的板块各自 403，不影响其他板块）。

    ⚠️ col_key 用 :path 转换器（#205d）：板块名可含「/」（如「2026年第9/10周」），
    encodeURIComponent 后 %2F 无法被 str 参数匹配 → 裸 404 Not Found；
    :path 在 raw path 上匹配（%2F 不是实体斜杠）再 URL-decode，还原完整 col_key。
    """
    key = (col_key or '').strip()
    row = dbq('SELECT * FROM board_columns WHERE col_key=?', (key,))
    if not row:
        raise HTTPException(404, '板块不存在或已删除')
    col = dict(row[0])
    # T-267i394（用户 2026-12-14）：**删除收束为管理员专属**
    if not is_admin(username) and username != SUPER_ADMIN:
        raise HTTPException(403, '仅管理员可删除板块')
    # T-213 结存板块冻结：不可编辑也不可删除（先在【结存】弹窗取消勾选解封后再操作）
    if col.get('sealed'):
        raise HTTPException(403, '该板块已结存（不可编辑/删除）；如需操作请先【解封】')
    bid, cname, cid = col['board_id'], col['column_name'], col['column_id']
    # 分级权限先于可见性校验（与 create_column 同款理由）
    perm_check(username, perm_chain(board_id=bid, column_id=cid), OP_DELETE, LV_COLUMN_OWNER,
               'column:' + key, min_level=LV_COLUMN_OWNER)
    boards, _cols = user_allowed(username)
    if boards is not None and bid not in boards:
        raise HTTPException(403, '无权删除该板块')
    # 编辑锁（2026-11-12）：板块本身被编辑中 → 409
    _lk = 'column:' + key
    _fresh = _lock_oneshot(_lk, username, '板块', '删除')
    # 板块下任意事项被他人编辑中 → 409（删板块连带删事项，事项锁同样要尊重）
    for r0 in dbq('SELECT card_id FROM cards WHERE board_id=? AND column_name=? AND deleted=0', (bid, cname)):
        h = lock_mgr.who(r0['card_id'])
        if h and h != username:
            raise HTTPException(409, f'板块下有事项正被 {_lock_holder_name(h)} 编辑中，无法删除板块')
    # 收集本板块全部主事项 id（子事项随主事项软删：parent_id 挂在主事项上）
    ids = [r['card_id'] for r in dbq('SELECT card_id FROM cards WHERE board_id=? AND column_name=? AND deleted=0',
                                     (bid, cname))]
    conn = get_conn()
    try:
        n_cards = len(ids)
        if ids:
            ph = ','.join('?' * len(ids))
            # ① 主事项 + 挂在其下的子事项一并软删（子事项可能带独立 column_name，按 parent_id 兜底）
            conn.execute(f'UPDATE cards SET deleted=1 WHERE card_id IN ({ph}) OR parent_id IN ({ph})',
                         ids + ids)
            # ② 子事项清单行随主事项失效
            conn.execute(f'DELETE FROM card_subtasks WHERE card_id IN ({ph})', ids)
        # ③ 板块元信息
        conn.execute('DELETE FROM board_columns WHERE col_key=?', (key,))
        # ④ 板块评论/操作记录随板块删除（T-0188；操作记录 2026-11-13）
        conn.execute('DELETE FROM column_comments WHERE col_key=?', (key,))
        conn.execute('DELETE FROM column_actions WHERE col_key=?', (key,))
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    log_action(bid, username, 'delete', f'删除板块 {cname}')
    log_column_action(key, username, 'delete',
                      f'删除板块：{cname}（连带事项 {n_cards} 条，软删可恢复）')
    audit_log(username, client_ip(request), 'delete', f'板块 {cname}',
              f'删除板块：{cname}（看板 {bid}，连带事项 {n_cards} 条，软删可恢复）', 'success')
    await ws_mgr.broadcast({'type': 'card_update', 'card_id': '*', 'by': username})
    if _fresh:
        _lock_release(_lk, username)
    return {'ok': True, 'col_key': key, 'deleted_cards': n_cards}


@app.post('/api/cards/{card_id}/pin')
async def pin_card(card_id: str, req: PinReq, username: str = Depends(require_writer), request: Request = None):
    """事项置顶/取消置顶（作用域：所在板块内部）"""
    cur = dbq('SELECT card_id, board_id, card_name FROM cards WHERE card_id=? AND deleted=0', (card_id,))
    if not cur:
        raise HTTPException(404, '事项不存在或已删除')
    boards, columns = user_allowed(username)
    if not perm_pass(dict(cur[0]), boards, columns):
        raise HTTPException(403, '无权操作该事项')
    val = 1 if req.pinned else 0
    dbe('UPDATE cards SET pinned=?, modified=? WHERE card_id=?',
        (val, time.strftime('%Y-%m-%d %H:%M:%S'), card_id))
    log_action(card_id, username, 'pin', f'{"置顶" if val else "取消置顶"} {cur[0]["card_name"]}')
    audit_log(username, client_ip(request), 'update', f'事项 {cur[0]["card_name"]}',
              f'{"置顶" if val else "取消置顶"}事项：{cur[0]["card_name"]}', 'success')
    await ws_mgr.broadcast({'type': 'card_update', 'card_id': '*', 'by': username})
    return {'ok': True, 'card_id': card_id, 'pinned': val}

# ---------------- API：编辑（写操作） ----------------
class CardUpdate(BaseModel):
    fields: dict        # 可编辑字段名->新值（version 单独传）

class CardCreate(BaseModel):
    board_id: str
    column_id: str = ''
    card_name: str
    fields: dict = {}
    parent_id: str = ''
    board_name: str = ''      # 全新看板（尚无卡片）建首卡时由前端传入
    week_no: str = ''         # 周数维度（如 2026年第41周）；留空 = 按创建日期自动计算

class CommentReq(BaseModel):
    content: str
    mentions: list[str] = []      # 被 @ 的成员姓名列表（分号分隔落库）

def log_action(card_id, username, action, detail=''):
    dbe('INSERT INTO actions (card_id, username, action, detail) VALUES (?,?,?,?)',
        (card_id, username, action, detail))

@app.put('/api/cards/{card_id}')
async def update_card(card_id: str, req: CardUpdate, username: str = Depends(require_writer), request: Request = None):
    # T-239：综合追加人员（无原生身份）仅可查看与评论 —— 数据变更护栏
    if _syn_write_denied(username, card_id=card_id):
        raise HTTPException(403, '综合看板追加人员仅可查看与评论，如需编辑请联系负责人或管理员')
    # 编辑锁（2026-11-12 check→acquire）：写路径即认领，堵住「不开弹窗直接调 API」绕锁的口子；
    # 弹窗持锁人（fresh=False）不受影响，保存后仍走末尾的释放。
    _lock_oneshot(card_id, username, '卡片', '保存')
    fields = req.fields
    if 'card_id' in fields: fields.pop('card_id')
    if 'version' in fields: fields.pop('version')
    if not fields:
        raise HTTPException(400, '没有可更新的字段')
    # T-267i102：字数限制（前后端同源）——【字数限制】页配置的上/下限在保存时生效
    text_check_field('card_name', fields.get('card_name'))
    text_check_field('card_desc', fields.get('description'))
    # 乐观锁：先取当前 version + board_id
    cur = dbq('SELECT version, parent_id, begin, due, board_id, column_id, column_name, owner, cc, status, completed '
              'FROM cards WHERE card_id=? AND deleted=0', (card_id,))
    if not cur:
        raise HTTPException(404, '卡片不存在或已删除')
    # T-267i390（用户 2026-12-14）：**结存 = 终态** —— 结存板块下的事项一律不可改写
    #   （含状态/负责人/参与人/内容；如需操作先在【结存】中解封）
    _sealed_row = dbq('SELECT sealed FROM board_columns WHERE board_id=? AND column_id=?',
                      (cur[0]['board_id'], cur[0]['column_id'] or ''))
    if _sealed_row and (_sealed_row[0]['sealed'] or 0):
        raise HTTPException(403, '该事项所属板块已结存（终态，不可修改）；如需操作请先在【结存】中解封')
    # T-267i394：**关闭**同样冻结（关闭 = 结存的轻量版；结存优先，先判结存再判关闭）
    _cl = dbq('SELECT closed FROM cards WHERE card_id=?', (card_id,))
    if _cl and (_cl[0]['closed'] or 0):
        raise HTTPException(403, '该事项已关闭（终态，不可修改）；如需修改请先在编辑界面【开启】')
    if cur[0]['parent_id']:
        _pc = dbq('SELECT closed FROM cards WHERE card_id=?', (cur[0]['parent_id'],))
        if _pc and (_pc[0]['closed'] or 0):
            raise HTTPException(403, '父事项已关闭，子事项不可修改；如需修改请先开启父事项')
    # 分级权限（2026-11-02）：修改事项分两档 ——
    #   · 内容字段（状态/描述/时间/周数…）→ 参与人级即可（OP_EDIT_CONTENT）
    #   · 归属类字段（负责人 owner / 参与人 cc）→ 需负责人级，且**单独判定**
    #     （授予他人权限比改内容权限更高）
    # ⚠️ 归属类字段必须**先剔除**，否则参与人改内容时会连带触发指派判定而被拒。
    # ⚠️ **权限内核先于可见性校验**：可见性（能不能看见）是独立维度，
    #    但它的 403 提示会掩盖分级权限的真实原因 —— 先跑内核，错误体才准确。
    assign_fields = {}
    if 'owner' in fields:
        assign_fields['owner'] = fields.pop('owner')
    if 'cc' in fields:
        assign_fields['cc'] = fields.pop('cc')
    # 2026-11-10 #130：状态勾选（完成/进行中）= **仅事项负责人**可变更 ——
    #   参与人可改内容（描述/日期等），但不能替负责人勾完成或改状态。
    #   单独拆出判定（避免并入通用内容字段触发参与人级放行），错误文案明确。
    status_fields = {}
    if 'status' in fields:
        status_fields['status'] = fields.pop('status')
    if 'status_name' in fields:
        status_fields['status_name'] = fields.pop('status_name')
    # T-216 完成时间：与状态同一权限档（仅事项负责人）——它是「切为已完成」的
    # 落点字段，能改状态的人才能改它，避免参与人代填完成时间。
    if 'completed' in fields:
        status_fields['completed'] = fields.pop('completed')
    _chain = perm_chain(card_id=card_id)
    if fields:
        perm_check(username, _chain, OP_EDIT_CONTENT, LV_CARD_OWNER, 'card:' + card_id,
                   min_level=LV_PARTICIPANT)
    if status_fields:
        if PERM_ENABLED and not (is_admin(username) or username == SUPER_ADMIN
                                 or has_role(dbq, username, _chain, LV_CARD_OWNER)):
            raise HTTPException(403, '仅事项负责人可变更事项状态（完成勾选/状态更新），如需调整请联系负责人或管理员')
        # T-191i 状态联动：父事项设为「已完成」的前置条件 = 全部子事项均已完成。
        # 子事项自身无下级，不受此约束。
        if status_fields.get('status') == 'done':
            _kids = dbq("SELECT COUNT(*) AS c FROM cards WHERE parent_id=? AND deleted=0"
                        " AND status<>'done'", (card_id,))
            if _kids[0]['c'] > 0:
                raise HTTPException(400, f'该事项下还有 {_kids[0]["c"]} 个子事项未完成，无法设置为「已完成」；'
                                         f'请先完成全部子事项')
        fields.update(status_fields)
    if assign_fields.get('owner'):
        perm_check(username, _chain, OP_ASSIGN_OWNER, LV_CARD_OWNER, 'card:' + card_id,
                   min_level=LV_COLUMN_OWNER)
    if assign_fields.get('cc'):
        perm_check(username, _chain, OP_ASSIGN_PARTICIPANT, LV_CARD_OWNER, 'card:' + card_id,
                   min_level=LV_CARD_OWNER)
    # T-260（用户立规）：事项负责人为必填项——更新携带 owner 字段且为空 → 拒绝保存
    if 'owner' in assign_fields and not [x for x in str(assign_fields.get('owner') or '').replace('；', ';').split(';') if x.strip()]:
        raise HTTPException(400, '事项负责人为必填项，不能清空；如需调整请直接改为其他负责人')
    # 归属字段判定通过后再合并回去（保证后续 UPDATE 语句带上它们）
    # 范围剔除（2026-11-17 用户要求）：事项负责人/参与人候选 = 上级板块
    # （缺省回退看板）负责人+参与人 ∩ 归属部门池；cards 存**姓名**，
    # allowed 是账号集 → 经映射比对，池外姓名直接除名（响应带回 removed）。
    # 子事项层级约束（2026-11-17 用户要求）：候选 = **父事项**的负责人+参与人
    # （与前端 parentCardPool 同口径），卡片原有人员放行（存量指派可原样保存）。
    # #230 约束（2026-11-27 用户立规）：事项人员必须以**板块人员**为依托——
    # 所属板块负责人/参与人全空时禁止指派（含管理员，约束高于池豁免）；
    # 已有人员的事项也不得移入无人员板块（防止「板块没人、事项有人」层级倒挂）。
    _tgt_col_id = str(fields.get('column_id') or cur[0]['column_id'] or '')
    if assign_fields and _col_acl_all_empty(cur[0]['board_id'], _tgt_col_id,
                                            column_name=str(fields.get('column_name') or cur[0]['column_name'] or '')):
        raise HTTPException(400, '所属板块未配置负责人/参与人，请先在板块编辑中配置板块人员，再指派事项负责人/参与人')
    if fields.get('column_id') and str(fields['column_id']) != str(cur[0]['column_id'] or '') \
            and (cur[0]['owner'] or cur[0]['cc']) \
            and _col_acl_all_empty(cur[0]['board_id'], str(fields['column_id'])):
        raise HTTPException(400, '目标板块未配置负责人/参与人，无法移入（该事项带有负责人/参与人）')
    _removed_assign = []
    try:
        _pnames = _parent_card_allowed_names(cur[0]['parent_id']) \
            if cur[0]['parent_id'] else None
        # T-267i430：assign_fields 里的 owner/cc 先归一到账号
        for _k in ('owner', 'cc'):
            if _k in assign_fields:
                assign_fields[_k] = _p_accs(assign_fields[_k] or '')
        if _pnames is not None:
            _orig_names = set()
            for _k0 in ('owner', 'cc'):
                _orig_names |= _p_set(cur[0][_k0] or '')
            _allowed_names = {_p_acc_tok(x) for x in _pnames} | _orig_names
            for _k in ('owner', 'cc'):
                if _k in assign_fields:
                    _vals = _people_split(assign_fields[_k] or '')
                    _kept = [x for x in _vals if x in _allowed_names]
                    _removed_assign += [x for x in _vals if x not in _allowed_names]
                    assign_fields[_k] = ';'.join(_kept)
        else:
            # 池按**目标板块**算（#140）：PUT 可带 column_id 移动板块 → 移入板块的池生效；
            # column_id 查不到板块行时按板块名兜底（fields 或卡片现值）
            _tgt_col = str(fields.get('column_id') or cur[0]['column_id'] or '')
            _tgt_cname = str(fields.get('column_name') or cur[0]['column_name'] or '')
            _card_allowed = _card_allowed_accounts(cur[0]['board_id'], _tgt_col, username,
                                                   column_name=_tgt_cname)
            if _card_allowed is not None:
                _allowed_names = set(_card_allowed)        # 账号空间（T-267i430）
                # 存量放行（2026-11-17）：卡片原有人员可原样保存（与子事项分支、
                # 前端 poolViolation 的 origNames 放行同口径）
                for _k0 in ('owner', 'cc'):
                    _allowed_names |= _p_set(cur[0][_k0] or '')
                for _k in ('owner', 'cc'):
                    if _k in assign_fields:
                        _vals = _people_split(assign_fields[_k] or '')
                        _kept = [x for x in _vals if x in _allowed_names]
                        _removed_assign += [x for x in _vals if x not in _allowed_names]
                        assign_fields[_k] = ';'.join(_kept)
    except Exception:
        _removed_assign = []      # 池计算异常不阻断保存（fail-open，与可见性口径分离）
    # T-267i163：负责人自动从参与人除名（静默，无提示）；owner/cc 双向互斥。
    # 只写有变化的一侧（改 cc 时若 owner 未变不重复写 owner）。
    if assign_fields:
        _cur_ow = (cur[0]['owner'] or '')
        _cur_cc = (cur[0]['cc'] or '')
        _ow2, _cc2 = _excl_owner_pair(assign_fields.get('owner', _cur_ow),
                                      assign_fields.get('cc', _cur_cc), ';')
        if 'owner' in assign_fields or _ow2 != _cur_ow:
            assign_fields['owner'] = _ow2
        if 'cc' in assign_fields or _cc2 != _cur_cc:
            assign_fields['cc'] = _cc2
    fields.update(assign_fields)
    check_board_access(cur[0]['board_id'], username)
    # 板块级校验：账号被限定了某看板的板块白名单时，不得把事项移入不可见的板块
    if fields.get('column_id'):
        check_column_access(cur[0]['board_id'], str(fields.get('column_id')), username)
    # 周数维度：格式校验；清空则回落到「按开始日期（空回退创建日期）所在自然周」
    # #205s（2026-11-18 需求2）：默认起始周数取值来源由创建日期改为开始日期
    if 'week_no' in fields:
        raw = str(fields.get('week_no') or '').strip()
        if raw:
            fields['week_no'] = _norm_weeks(raw)   # #205p 多周归一（;分隔，去重升序）
        else:
            crow = dbq('SELECT begin, created FROM cards WHERE card_id=?', (card_id,))
            fields['week_no'] = week_label((crow[0]['begin'] if crow else '') or (crow[0]['created'] if crow else '')) if crow else ''
    cur_ver = cur[0]['version']
    # 子事项时间约束：起始 ≥ 父起始，截止 ≤ 父截止
    if cur[0]['parent_id']:
        p_row = dbq('SELECT begin, due FROM cards WHERE card_id=? AND deleted=0', (cur[0]['parent_id'],))
        if p_row:
            p_begin, p_due = (p_row[0]['begin'] or ''), (p_row[0]['due'] or '')
            s_begin = fields.get('begin', cur[0]['begin'] or '')
            s_due = fields.get('due', cur[0]['due'] or '')
            if s_begin and p_begin and s_begin < p_begin:
                raise HTTPException(400, f'子事项起始时间不能早于父事项（父起始 {p_begin}）')
            if s_due and p_due and s_due > p_due:
                raise HTTPException(400, f'子事项截止时间不能晚于父事项（父截止 {p_due}）')
            if s_begin and s_due and s_begin > s_due:
                raise HTTPException(400, '子事项起始时间不能晚于截止时间')
    # 构建 SET
    cols = [k for k in fields if k in CARD_FIELDS]
    if not cols:
        raise HTTPException(400, '字段名不合法')
    sets = ', '.join(f'{c}=?' for c in cols) + ', version=version+1, modified=?'
    vals = [str(fields[c]) for c in cols] + [time.strftime('%Y-%m-%d %H:%M:%S')]
    # 乐观锁 WHERE version=?
    res = dbe(f'UPDATE cards SET {sets} WHERE card_id=? AND deleted=0 AND version=?',
              vals + [card_id, cur_ver])
    if res.rowcount == 0:
        raise HTTPException(409, '数据已被他人修改，请刷新后重试')
    # T-191j 结算：事项处于「已完成」时结算逾期天数（转入 done、或 done 状态下改
    # 截止日/完成时间 → 重算）。T-222：参照日 = **完成时间**（已有 completed → 用它算；
    # 没有 → 结算当天）。离开 done 不写（旧结算值留档，前端仅在 done 态展示）。
    if 'status' in fields or 'due' in fields or 'completed' in fields:
        _srow = dbq('SELECT status, due, completed FROM cards WHERE card_id=?', (card_id,))
        if _srow and _srow[0]['status'] == 'done':
            dbe('UPDATE cards SET overdue_days=? WHERE card_id=?',
                (_settle_days(_srow[0]['due'], _srow[0]['completed']), card_id))
    # T-216 完成时间自动填充：**首次转入「已完成」**且未显式提供 completed 且原值为空
    #   → 按切换日期填充。已有值保留（用户改过）；离开 done 不清空（留档）。
    #   与倒计时联动：倒计时展示由 status/due/overdue_days 驱动，本字段只作记录，
    #   互不覆盖 —— completed 仅在本分支与用户显式保存两条路径写入。
    if 'status' in fields and fields.get('status') == 'done' \
            and (cur[0]['status'] or '') != 'done' and 'completed' not in fields \
            and not (cur[0]['completed'] or ''):
        dbe('UPDATE cards SET completed=? WHERE card_id=?',
            (time.strftime('%Y-%m-%d'), card_id))
    # T-267i382：完成 → 锁定基本信息；撤销完成 → 解锁（恢复跟随组织架构）
    if 'status' in fields:
        _st = dbq('SELECT status FROM cards WHERE card_id=?', (card_id,))
        _now_st = (_st[0]['status'] if _st else '')
        if _now_st == 'done' and (cur[0]['status'] or '') != 'done':
            _snap_lock_card(card_id, username)
        elif _now_st != 'done' and (cur[0]['status'] or '') == 'done':
            _snap_unlock_card(card_id, username)
    log_action(card_id, username, 'update', json.dumps(fields, ensure_ascii=False)[:500])
    audit_log(username, client_ip(request), 'update', f'卡片 {card_id}', '更新字段：' + '、'.join(fields.keys()), 'success')
    # 释放锁 + 广播
    lock_mgr.release(card_id, username)
    await ws_mgr.broadcast({'type': 'card_update', 'card_id': card_id,
        'by': username}, exclude=username)
    return {'ok': True, 'removed': _account_names(_removed_assign)}

@app.post('/api/cards')
async def create_card(req: CardCreate, username: str = Depends(require_writer), request: Request = None):
    # T-267i102：字数限制（前后端同源）
    text_check_field('card_name', req.card_name)
    text_check_field('card_desc', (req.fields or {}).get('description'))
    import uuid
    new_id = 'NC' + str(int(time.time() * 1000))
    # 子事项：board 继承父卡片（防跨看板权限漏洞），并校验父存在且可见
    if req.parent_id:
        parent = dbq('SELECT * FROM cards WHERE card_id=? AND deleted=0', (req.parent_id,))
        if not parent:
            raise HTTPException(404, '父事项不存在或已删除')
        boards, columns = user_allowed(username)
        if not perm_pass(dict(parent[0]), boards, columns):
            raise HTTPException(403, '父事项不可见，无法创建子事项')
        # 层级限制：本期只支持「主事项 → 子事项」两层。
        # 父事项自身已有父级 → 说明它已经是子事项，不能再往下挂（防止出现第三层）。
        if (parent[0]['parent_id'] or ''):
            raise HTTPException(400, '本期不支持更深层级：子事项下不能再创建子事项')
        req.board_id = parent[0]['board_id']
        req.column_id = ''
        _perm_col = parent[0]['column_id'] or ''   # T-267i333：子事项的权限判定沿用父事项板块
        # 时间约束：子事项起始 ≥ 父起始，截止 ≤ 父截止，且起始 ≤ 截止
        f = req.fields or {}
        p_begin, p_due = (parent[0]['begin'] or ''), (parent[0]['due'] or '')
        s_begin, s_due = (f.get('begin') or ''), (f.get('due') or '')
        if s_begin and p_begin and s_begin < p_begin:
            raise HTTPException(400, f'子事项起始时间不能早于父事项（父起始 {p_begin}）')
        if s_due and p_due and s_due > p_due:
            raise HTTPException(400, f'子事项截止时间不能晚于父事项（父截止 {p_due}）')
        if s_begin and s_due and s_begin > s_due:
            raise HTTPException(400, '子事项起始时间不能晚于截止时间')
    if not req.parent_id:
        _perm_col = req.column_id or ''
    # 仅继承看板元数据（board_name），业务字段（含日期/状态/负责人等）不继承——
    # 否则新建的"无时间父卡"会悄悄带上同看板第一张卡的 begin/due，导致子事项时间校验误判
    # （#207-bis：boards.workspace_id 已下线，不再随卡继承）
    base = dbq('SELECT * FROM cards WHERE board_id=? AND deleted=0 LIMIT 1', (req.board_id,))
    vals = {}
    if base:
        b = dict(base[0])
        vals['board_name'] = b.get('board_name', '')
    else:
        # 全新看板（尚无任何卡片）：使用建卡请求传入的看板名，保证首卡正确带出
        vals['board_name'] = (req.board_name or req.board_id).strip()
    # 分级权限（2026-11-02）：新增事项 = 板块负责人及以上（看板/架构负责人继承）
    # ⚠️ 权限内核先于可见性校验（与 create_column 同款理由）
    # T-213 结存板块：禁止新增事项（结存板块冻结，前端板块下拉已排除，此处兜底）
    if req.parent_id:
        _pc = dbq('SELECT closed FROM cards WHERE card_id=?', (req.parent_id,))
        if _pc and (_pc[0]['closed'] or 0):
            raise HTTPException(403, '父事项已关闭，不能新增子事项；如需新增请先开启父事项')   # T-267i394
    _tgt_col = dbq('SELECT sealed FROM board_columns WHERE board_id=? AND column_id=?',
                   (req.board_id, _perm_col or ''))   # T-267i333：子事项按父板块判定结存
    if _tgt_col and (_tgt_col[0]['sealed'] or 0):
        raise HTTPException(403, '该板块已结存，不能新增事项；如需操作请先在【结存】中解封')
    perm_check(username, perm_chain(board_id=req.board_id, column_id=_perm_col),
               OP_CREATE, LV_COLUMN_OWNER, 'board:' + req.board_id, min_level=LV_COLUMN_OWNER)
    check_board_access(req.board_id, username)
    # T-239：综合追加人员（无原生身份）仅可查看与评论 —— 禁止新增
    if _syn_write_denied(username, board_id=req.board_id, column_id=req.column_id or ''):
        raise HTTPException(403, '综合看板追加人员仅可查看与评论，如需编辑请联系负责人或管理员')
    # 指派类字段（owner / cc）单独判定：授予他人权限，权限高于普通新增
    _flds = req.fields or {}
    # T-260（用户立规）：事项负责人为必填项，放空不给保存；
    # 子事项未显式指定时自动继承父事项负责人（规则全覆盖且不阻断子事项流程）
    if not (req.parent_id and not _flds.get('owner')):
        _own = str(_flds.get('owner') or '').replace('；', ';')
        if not [x for x in _own.split(';') if x.strip()]:
            raise HTTPException(400, '事项负责人为必填项，请先指定负责人再保存')
    elif req.parent_id and not _flds.get('owner'):
        _pcard = dbq('SELECT owner FROM cards WHERE card_id=? AND deleted=0', (req.parent_id,))
        if _pcard and (_pcard[0]['owner'] or '').strip():
            _flds['owner'] = _pcard[0]['owner']
    if _flds.get('owner'):
        perm_check(username, perm_chain(board_id=req.board_id, column_id=_perm_col),
                   OP_ASSIGN_OWNER, LV_CARD_OWNER, 'board:' + req.board_id,
                   min_level=LV_COLUMN_OWNER)
    if _flds.get('cc'):
        perm_check(username, perm_chain(board_id=req.board_id, column_id=_perm_col),
                   OP_ASSIGN_PARTICIPANT, LV_CARD_OWNER, 'board:' + req.board_id,
                   min_level=LV_COLUMN_OWNER)
    # #230 约束（2026-11-27 用户立规）：主卡带负责人/参与人时，所属板块必须已配置板块人员
    # （含管理员——约束高于池豁免；子事项走父事项人员池，不受此限）
    if (not req.parent_id) and (_flds.get('owner') or _flds.get('cc')) \
            and _col_acl_all_empty(req.board_id, req.column_id or ''):
        raise HTTPException(400, '所属板块未配置负责人/参与人，请先在板块编辑中配置板块人员，再新建带人员的事项')
    # 范围剔除（2026-11-17 用户要求）：事项负责人/参与人候选 = 上级板块
    # （缺省回退看板）负责人+参与人 ∩ 部门池；cards 存姓名 → 映射比对后除名。
    # 子事项层级约束（2026-11-17 用户要求）：候选 = **父事项**的负责人+参与人
    # （与前端 parentCardPool 同口径；此前子事项 board_id 为空走 fail-open 无约束）
    _removed_create = []
    # T-267i430：owner/cc **以账号为锚点**落库（入参给人名也先归一到账号，比较全部在账号空间进行）
    for _k in ('owner', 'cc'):
        if _flds.get(_k):
            _flds[_k] = _p_accs(_flds[_k])
    try:
        _pnames = _parent_card_allowed_names(req.parent_id) if req.parent_id else None
        if _pnames is not None:
            _pnames = {_p_acc_tok(x) for x in _pnames}
            for _k in ('owner', 'cc'):
                if _flds.get(_k):
                    _vals = _people_split(_flds[_k])
                    _kept = [x for x in _vals if x in _pnames]
                    _removed_create += [x for x in _vals if x not in _pnames]
                    _flds[_k] = ';'.join(_kept)
        else:
            _cc_allowed = _card_allowed_accounts(req.board_id, str(req.column_id or ''), username,
                                                 column_name=str(_flds.get('column_name') or ''))
            if _cc_allowed is not None:
                _allowed_names = set(_cc_allowed)          # 账号空间（T-267i430）
                for _k in ('owner', 'cc'):
                    if _flds.get(_k):
                        _vals = _people_split(_flds[_k])
                        _kept = [x for x in _vals if x in _allowed_names]
                        _removed_create += [x for x in _vals if x not in _allowed_names]
                        _flds[_k] = ';'.join(_kept)
    except Exception:
        _removed_create = []      # 池计算异常不阻断创建（fail-open）
    # T-267i163：负责人自动从参与人除名（静默，无提示）
    if _flds.get('owner') or _flds.get('cc'):
        _o, _c = _excl_owner_pair(_flds.get('owner') or '', _flds.get('cc') or '', ';')
        _flds['owner'], _flds['cc'] = _o, _c
        req.fields = _flds
    vals.update(req.fields)
    # #205n（2026-11-18）：创建未指定状态 → 默认「进行中」（前端 NEW_CARD_STATUS
    # 已同默认；此处兜底 API 直调/绕过前端场景，保证无 status 落库不再为空）
    if not (vals.get('status') or '').strip():
        vals['status'] = 'progressing'
    if not (vals.get('status_name') or '').strip():
        vals['status_name'] = '进行中'
    vals['card_id'] = new_id
    vals['board_id'] = req.board_id
    vals['column_id'] = req.column_id or vals.get('column_id', '')
    # 板块级校验：账号被限定了某看板的板块白名单时，不得写入不可见的板块
    check_column_access(req.board_id, vals['column_id'], username)
    # 客户端没带板块名时，按 column_id 从板块元信息里取（避免事项挂到空板块名）
    if not vals.get('column_name') and vals.get('column_id'):
        crow = dbq('SELECT column_name FROM board_columns WHERE board_id=? AND column_id=? LIMIT 1',
                   (req.board_id, vals['column_id']))
        if crow:
            vals['column_name'] = crow[0]['column_name']
    vals['card_name'] = req.card_name
    vals['creator'] = username
    vals['created'] = time.strftime('%Y-%m-%d %H:%M:%S')
    vals['parent_id'] = req.parent_id
    # 周数维度：默认取**开始日期**（空回退创建日期）所处的自然周；前端显式传入时以其为准（可手动调整）
    # #205s（2026-11-18 需求2）：默认起始周数取值来源由创建日期改为开始日期
    vals['week_no'] = _norm_weeks(req.week_no or vals.get('week_no', '')) or week_label(vals.get('begin') or vals['created'])   # #205p 多周归一
    cols = [k for k in CARD_FIELDS if k in vals]
    dbe(f'INSERT INTO cards ({",".join(cols)}) VALUES ({",".join("?"*len(cols))})',
        [vals[k] for k in cols])
    # T-191j 结算：新建即「已完成」且带截止日期 → 直接结算一次（口径与 update_card 一致）
    if (vals.get('status') or '') == 'done':
        dbe('UPDATE cards SET overdue_days=? WHERE card_id=?',
            (_settle_days(vals.get('due')), new_id))
    # 事项带板块名时，确保板块元信息存在（否则该板块在板块列表里没有创建日期/性质/置顶位）
    cname = (vals.get('column_name') or '').strip()
    if cname and not req.parent_id:
        ensure_column(req.board_id, cname, vals.get('column_id') or '', username,
                      vals.get('created') or time.strftime('%Y-%m-%d %H:%M:%S'))
    log_action(new_id, username, 'create', f'{req.card_name} (parent={req.parent_id or "-"})')
    audit_log(username, client_ip(request), 'create', f'卡片 {new_id}', f'新建卡片：{req.card_name}' + (f'（父事项 {req.parent_id}）' if req.parent_id else ''), 'success')
    await ws_mgr.broadcast({'type': 'card_create', 'card_id': new_id,
        'board_id': req.board_id, 'by': username}, exclude=username)
    return {'ok': True, 'card_id': new_id,
            'removed': _account_names(_removed_create)}

# ---------------- API：看板管理（新建看板） ----------------
class BoardCreateReq(BaseModel):
    board_name: str
    workspace_id: str = ''    # ⚠️ 已废弃（#207-bis）：boards.workspace_id 下线，本字段仅兼容旧客户端 payload（忽略）
    owner: str = ''
    sort: int = 0
    # #206 归属部门（必选）：新建即配置，去掉前端工作空间/负责人编辑
    dept: str = ''
    dept_node_id: int = 0

def _can_assign_board_dept(username: str, target_node_id) -> bool:
    """归属部门**设置权限**分级判定（2026-11-20 用户需求）。

    · 超级管理员 / 管理员 → 任意部门（含中心级「财务中心」）；
    · 中心级归属（dept_node_id 指向 center 节点）→ 仅 **中心负责人 / 总经理**
      （在该 center 节点担任负责岗位 → center 节点 ∈ _arch_owner_nodes）；
    · 部门级归属 → 仅**该部门自身**的负责人（目标节点 ∈ _arch_owner_nodes）——
      部门负责人不能把看板设到别的部门，更不能设为财务中心。
    PERM_ENABLED=False 时放行（与架构层其余门槛口径一致）。
    target_node_id 为 0/None（未配置归属）时不收紧（编辑保留原值场景）。
    """
    if username == SUPER_ADMIN or is_admin(username):
        return True
    if not PERM_ENABLED:
        return True
    try:
        nid = int(target_node_id or 0)
    except (TypeError, ValueError):
        nid = 0
    if not nid:
        return True
    return nid in _arch_owner_nodes(username)


@app.post('/api/boards')
def create_board(req: BoardCreateReq, username: str = Depends(require_writer), request: Request = None):
    """新建看板（部门负责人及以上，2026-11-02 分级；#206 归属部门改为必选）。
    创建时同步写入 board_config（归属部门），不再需要二次配置。"""
    # T-267i102：字数限制（前后端同源）
    text_check_field('board_name', req.board_name)
    import time
    name = (req.board_name or '').strip()
    if not name:
        raise HTTPException(400, '看板名称不能为空')
    bid = 'B' + str(int(time.time() * 1000))
    # 分级权限（2026-11-02）：新增看板 = 架构负责人及以上
    # #205ad-cis（2026-11-19 用户确认）：收窄为**部门负责人及以上** ——
    # 小组组长（group_leader）不算架构负责人、无新建看板权（例：成本组组长林姝言）。
    # 管理员/超管放行；PERM_ENABLED=False 放行（与 arch_owner 口径一致）。
    if PERM_ENABLED and username != SUPER_ADMIN and not is_admin(username):
        if not _arch_head_nodes(dbq, username):
            raise HTTPException(403, '只有部门负责人及以上才能新建看板（小组组长无此权限）')
    # #206 归属部门必选 + 分级设置权限（只能设自己管理的部门；财务中心仅中心负责人/总经理/管理员）
    dept_node_id, dept, _is_center = _resolve_dept_node(req.dept, req.dept_node_id)
    if not dept:
        raise HTTPException(400, '归属部门必选（取自【架构管理】的部门层级）')
    _validate_board_config(dept, '启用')   # 部门名必须在架构中真实存在
    if not _can_assign_board_dept(username, dept_node_id):
        raise HTTPException(403, '你无权将看板归属到「%s」（仅超级管理员/管理员/该部门负责人可设置）' % dept)
    dbe('INSERT OR REPLACE INTO boards (board_id, board_name, owner, creator, sort, created_at)'
        ' VALUES (?,?,?,?,?,?)',
        (bid, name, (req.owner or username).strip(), username, req.sort,
         time.strftime('%Y-%m-%d %H:%M:%S')))
    # 归属部门同步落配置（#206：新建即配置，看板不再出现「未配置」游离态）
    try:
        dbe('INSERT INTO board_config (board_id, dept, dept_node_id, status, remark, created_at)'
            ' VALUES (?,?,?,?,?,datetime(\'now\',\'localtime\'))',
            (bid, dept, dept_node_id, '启用', ''))
    except sqlite3.IntegrityError:
        pass    # 并发重复创建等场景：配置已存在则沿用
    audit_log(username, client_ip(request), 'board_create', f'看板 {bid}',
              f'新建看板：{name}（归属部门 {dept}）', 'success')
    return {'ok': True, 'board_id': bid, 'board_name': name, 'dept': dept, 'dept_node_id': dept_node_id}


class BoardArchiveReq(BaseModel):
    """#205ad 封存/启用看板：true=封存（不对外展示），false=启用（恢复）"""
    archived: bool


# ---------------- T-213 板块结存（2026-11-24 用户需求）----------------
def _can_seal_board(username: str, board_id: str) -> bool:
    """结存权限 = 看板封存同口径：该看板归属部门的架构负责人（管理员/超管放行任意；
    未配置归属部门 fail-closed 仅管理员/超管）。"""
    if username == SUPER_ADMIN or is_admin(username):
        return True
    cfg = dbq('SELECT dept, dept_node_id FROM board_config WHERE board_id=?', (board_id,))
    node_id = _dept_node_of_board(cfg[0]['dept'], cfg[0]['dept_node_id']) if cfg else 0
    if not node_id:
        return False
    try:
        perm_check_arch_scope(username, OP_UPDATE, 'board:' + board_id, node_id=node_id,
                              action_desc='结存或解封该看板下的板块（不在你负责的架构范围内）')
        return True
    except HTTPException:
        return False


@app.get('/api/columns-seal')
def get_columns_seal(board_id: str, username: str = Depends(require_writer)):
    """结存弹窗数据：该看板下全部板块（含结存态）。can_seal = 看板封存同口径。"""
    rows = dbq('SELECT board_id, board_name, archived FROM boards WHERE board_id=?', (board_id,))
    if not rows:
        raise HTTPException(404, '看板不存在')
    can_seal = _can_seal_board(username, board_id)
    cols = [{'col_key': c['col_key'], 'column_name': c['column_name'],
             'category': c['category'] or COLUMN_CATEGORY_DEFAULT,
             'sealed': bool(c['sealed'])}
            for c in dbq('SELECT col_key, column_name, category, sealed FROM board_columns '
                         'WHERE board_id=? ORDER BY rowid', (board_id,))]
    return {'board_id': board_id, 'board_name': rows[0]['board_name'],
            'can_seal': can_seal, 'columns': cols}


class ColumnsSealReq(BaseModel):
    """T-213 结存保存：sealed = 全量勾选态（col_key 列表；列表外板块 = 解封）"""
    sealed: list = []


@app.post('/api/columns-seal/{board_id}')
async def save_columns_seal(board_id: str, req: ColumnsSealReq,
                            username: str = Depends(require_writer), request: Request = None):
    """保存板块结存态（全量勾选态提交，与该看板现有板块做差量 UPDATE）。

    权限：看板封存同口径（_can_seal_board）。结存板块：不可见+不可编辑，
    徽标 n/N 不计；取消勾选 = 解封。
    """
    if not _can_seal_board(username, board_id):
        raise HTTPException(403, '仅该看板归属部门的架构负责人/管理员可以结存板块')
    rows = dbq('SELECT board_id FROM boards WHERE board_id=?', (board_id,))
    if not rows:
        raise HTTPException(404, '看板不存在')
    want = {x.strip() for x in (req.sealed or []) if x.strip()}
    cols = dbq('SELECT col_key, column_name, sealed FROM board_columns WHERE board_id=?', (board_id,))
    unknown = [k for k in want if k not in {c['col_key'] for c in cols}]
    if unknown:
        raise HTTPException(400, '板块不属于该看板：%s' % '、'.join(unknown[:5]))
    on = off = 0
    for c in cols:
        to = 1 if c['col_key'] in want else 0
        if (c['sealed'] or 0) != to:
            dbe('UPDATE board_columns SET sealed=? WHERE col_key=?', (to, c['col_key']))
            # T-267i390（用户 2026-12-14）：**结存 = 与完成同等的终态** ——
            #   结存时固化小组/负责人/参与人（后续组织架构调整、移组都不再改写）；
            #   解封只释放「结存」这层锁定，板块仍完成则保留。
            _r = dbq('SELECT board_id, column_id FROM board_columns WHERE col_key=?', (c['col_key'],))
            if _r:
                if to:
                    _snap_lock_column(_r[0]['board_id'], _r[0]['column_id'], username, kind='sealed')
                else:
                    _snap_unlock_column(_r[0]['board_id'], _r[0]['column_id'], username, kind='sealed')
            on += to
            off += (1 - to)
    audit_log(username, client_ip(request), 'update', f'看板 {board_id} 板块结存',
              f'板块结存：结存 {on} 个、解封 {off} 个（勾选态 {len(want)}/{len(cols)}）', 'success')
    await ws_mgr.broadcast({'type': 'card_update', 'card_id': '*', 'by': username})
    return {'ok': True, 'sealed_on': on, 'sealed_off': off,
            'sealed_total': len(want)}


@app.post('/api/boards/{board_id}/archive')
async def archive_board(board_id: str, req: BoardArchiveReq,
                        username: str = Depends(require_writer), request: Request = None):
    """封存 / 启用看板（#205ad 2026-11-19 用户需求；#205ab-2 收窄）。

    权限：**仅该看板归属部门的架构负责人**（归属部门在操作者的负责范围内；
    管理员/超管放行任意看板）。看板负责人 / 板块负责人 / 参与人 / 普通成员
    一律 403 拦截；未配置归属部门的看板仅管理员/超管可操作（fail-closed）。

    封存后：普通视图（看板 tabs / 事项列表 / 搜索 / 导出 / 统计）一律不可见
    （user_allowed 默认过滤 archived=1），仅【看板管理】页可见
    （GET /api/boards?include_archived=1）。
    幂等：重复封存/重复启用直接返回成功，不写库。
    """
    rows = dbq('SELECT board_id, board_name, archived FROM boards WHERE board_id=?', (board_id,))
    if not rows:
        raise HTTPException(404, '看板不存在')
    row = rows[0]
    # #205ad-bis 权限收窄（用户确认）：仅**该看板归属部门的架构负责人**可封存/启用 ——
    # 归属部门取 board_config.dept_node_id；未配置归属部门的看板 fail-closed：
    # 仅超级管理员/管理员可操作（架构负责人角色本身不足以封存无归属看板）。
    # 看板负责人（boards.owner）无此权限 —— 负责人=管理权，不放大到封存级。
    cfg = dbq('SELECT dept, dept_node_id FROM board_config WHERE board_id=?', (board_id,))
    node_id = _dept_node_of_board(cfg[0]['dept'], cfg[0]['dept_node_id']) if cfg else 0
    if username == SUPER_ADMIN or is_admin(username):
        pass                       # 管理员/超管放行（任意看板）
    elif not node_id:
        raise HTTPException(403, '该看板未配置归属部门，仅超级管理员/管理员可封存或启用')
    else:
        perm_check_arch_scope(username, OP_UPDATE, 'board:' + board_id, node_id=node_id,
                              action_desc='封存或启用该看板（不在你负责的架构范围内）')
    to_arch = 1 if req.archived else 0
    if (row['archived'] or 0) == to_arch:
        return {'ok': True, 'board_id': board_id, 'archived': to_arch, 'noop': True}
    # #205ad-bis-3：封存写入时间与操作人（元数据）；启用清空（历史查审计日志）
    _unbound = 0
    if to_arch:
        dbe('UPDATE boards SET archived=1, archived_at=?, archived_by=? WHERE board_id=?',
            (time.strftime('%Y-%m-%d %H:%M:%S'), username, board_id))
        # T-267i155：封存即解除架构挂靠（架构管理不再显示「看板：xxx」；
        # 启用后需在架构管理里重新勾选绑定）
        _unbound = _unbind_board_from_workgroups(board_id)
    else:
        dbe('UPDATE boards SET archived=0, archived_at=NULL, archived_by=NULL WHERE board_id=?',
            (board_id,))
    verb = '封存' if to_arch else '启用'
    log_action(board_id, username, verb, f'{verb}看板：{row["board_name"]}')
    audit_log(username, client_ip(request), 'board_archive', f'看板 {board_id}',
              f'{verb}看板「{row["board_name"]}」（{"对外隐藏，解除架构挂靠 %d 处" % _unbound if to_arch else "恢复对外展示"}）', 'success')
    await ws_mgr.broadcast({'type': 'card_update', 'card_id': '*', 'by': username})
    return {'ok': True, 'board_id': board_id, 'board_name': row['board_name'],
            'archived': to_arch, 'unbound': _unbound}


# ---------------- API：复制（看板 / 板块 / 主事项 / 子事项） ----------------
# 统一约定：
#   ① **副本是全新记录**，与原记录不共享任何数据（新的主键 + 独立的配置行）；
#   ② 标题等关键字段在复制弹窗里可编辑，默认「原标题（副本）」；
#   ③ 复制后必须**重新选择上级归属**（看板 → 板块 → 主事项），
#      可选项仅限当前账号权限范围内的数据 —— 越权数据不可见、也不可选；
#   ④ 服务端对「源记录可见性」与「目标归属可见性」各校验一次，
#      前端过滤只是体验，服务端才是边界。
COPY_SUFFIX = '（副本）'


def _unique_copy_name(base: str, exists) -> str:
    """副本名称去重：'X（副本）' 已存在时追加序号 → 'X（副本2）'。"""
    name = base
    i = 1
    while exists(name):
        i += 1
        stem = base[:-1] if base.endswith('）') else base
        name = '%s%d%s' % (stem, i, '）')
    return name


class CopyBoardReq(BaseModel):
    # deep=True → **整套复制**：连带复制原看板下的板块、事项与子事项（2026-11-03）
    deep: bool = False
    board_name: str = ''       # 副本名称（留空 = 原名 +（副本））
    dept: str = ''             # 归属重选：归属部门
    dept_node_id: int = 0      # 归属重选：归属部门对应的架构节点 id
    status: str = ''           # 归属重选：状态（启用/封存）
    remark: str = ''


@app.post('/api/boards/{board_id}/copy')
async def copy_board(board_id: str, req: CopyBoardReq, username: str = Depends(require_writer),
                     request: Request = None):
    """复制看板：生成一份**独立副本**（配置随附，内容不复制）。

    · 副本与原看板不共享任何数据：新的 board_id + 独立的 board_config 行；
    · 归属重选：归属部门 / 属性 / 状态 / 备注 都能在复制弹窗里改；
    · 权限（2026-11-03 修订）：**对该看板有管理权即可复制**（can_edit 口径）——
      看板负责人 / 架构负责人（管辖范围内）/ 管理员。
      与 /api/boards 的 can_edit 能力位同一判定（perm.py 的 can_do），
      前端按钮显隐与后端放行天然一致。副本 owner = 当前账号。
    · ⚠️ deep=True 时整套复制（板块 + 事项 + 子事项），见 _deep_copy_board_content。
    · ⚠️ 归属年份不在看板层 —— 年份在板块层随板块复制（deep）或随配置沿用。
    """
    src = dbq('SELECT * FROM boards WHERE board_id=?', (board_id,))
    if not src:
        raise HTTPException(404, '看板不存在')
    src = dict(src[0])
    # 分级权限（2026-11-03）：复制看板 = 对源看板的**管理权**（can_edit 口径）。
    # ⚠️ 先于可见性校验（与 update_card 同款顺序）。
    perm_check(username, perm_chain(board_id=board_id),
               OP_UPDATE, LV_BOARD_OWNER, 'board:' + board_id,
               min_level=LV_BOARD_OWNER)
    cfg = dbq('SELECT * FROM board_config WHERE board_id=?', (board_id,))
    cfg = dict(cfg[0]) if cfg else {}
    # 归属重选：未填的项沿用原看板配置
    dept = (req.dept or cfg.get('dept') or '').strip()
    dept_node_id = req.dept_node_id or int(cfg.get('dept_node_id') or 0)
    if dept_node_id or dept:
        node_id, dept_name, _is_center = _resolve_dept_node(dept, dept_node_id)
        dept_node_id = node_id
        dept = dept_name or dept
    status = (req.status or cfg.get('status') or '启用').strip()
    remark = req.remark if req.remark != '' else (cfg.get('remark') or '')
    _validate_board_config(dept, status)
    name = (req.board_name or '').strip() or (src['board_name'] + COPY_SUFFIX)
    if not name:
        raise HTTPException(400, '看板名称不能为空')
    new_bid = 'BCP' + str(int(time.time() * 1000))
    now = time.strftime('%Y-%m-%d %H:%M:%S')
    conn = get_conn()
    try:
        conn.execute('INSERT INTO boards (board_id, board_name, owner, creator, sort, created_at, copy_from)'
                     ' VALUES (?,?,?,?,?,?,?)',
                     (new_bid, name, username, username, src['sort'], now, board_id))
        conn.execute('INSERT INTO board_config (board_id, dept, dept_node_id, status, remark, created_at)'
                     ' VALUES (?,?,?,?,?,?)',
                     (new_bid, dept, dept_node_id, status, remark, now))
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    # ── 整套复制（deep）：连带板块 + 事项 + 子事项（2026-11-03）──
    copied_cols = copied_cards = 0
    _grp_removed = []
    if getattr(req, 'deep', False):
        copied_cols, copied_cards, _grp_removed = _deep_copy_board_content(
            board_id, new_bid, name, username)
    log_action('__board__', username, 'copy', f'复制看板 {name}')
    audit_log(username, client_ip(request), 'board_copy', f'看板 {board_id}',
              f'复制看板「{src["board_name"]}」→「{name}」（归属部门 {dept or "未配置"}'
              + (f'；整套复制：板块 {copied_cols} 个、事项 {copied_cards} 条'
                 if getattr(req, 'deep', False) else '') + '）', 'success')
    await ws_mgr.broadcast({'type': 'card_update', 'card_id': '*', 'by': username})
    return {'ok': True, 'board_id': new_bid, 'board_name': name, 'copy_from': board_id,
            'dept': dept, 'dept_node_id': dept_node_id, 'status': status,
            'deep': bool(getattr(req, 'deep', False)),
            'copied_columns': copied_cols, 'copied_cards': copied_cards,
            'group_removed': _account_names(_grp_removed)}   # T-267i154：跨组负责人未复制


# ---------------- API：删除看板（连同其板块与事项） ----------------
# ⚠️ 语义（2026-11-04 用户要求）：「删除看板配置」这个操作**没用** ——
#    看板配置只是看板的一组维度（归属部门/属性/状态/备注），删掉配置并不删看板，
#    看板还在、事项还在，只是回到「未配置」状态 → 用户视角等于什么都没删掉。
#    改为**删除看板本身**：连同板块、事项、子事项、配置一起清掉。
#
# ① 单条：DELETE /api/boards/{board_id}
#    权限 = **看板负责人及以上**（can_delete 能力位，后端口径一致）。
# ② 批量：POST /api/boards/bulk-delete（仅管理员，与原「删除所选」口径相同）
#
# 事项采用**软删**（cards.deleted=1）—— 数据仍可通过全局备份/恢复找回，
# 但看板不会再出现在任何列表里（列表口径 = boards 表 ∪ 未删卡片派生的看板）。
BOARD_DELETE_FIELDS = ('board_config', 'board_columns', 'cards', 'card_subtasks')


def _purge_board(bid: str) -> dict:
    """物理清除一个看板及其附属数据（板块 / 事项 / 子事项 / 配置 / 绑定残留）。

    返回 {'cards': n, 'columns': n} —— 供接口回显删了什么。
    ⚠️ 事项走**软删**（deleted=1），便于事后用全局备份恢复找回。
    """
    bid = (bid or '').strip()
    conn = get_conn()
    try:
        n_cards = conn.execute('SELECT COUNT(*) FROM cards WHERE board_id=? AND deleted=0',
                                (bid,)).fetchone()[0]
        n_cols = conn.execute('SELECT COUNT(*) FROM board_columns WHERE board_id=?',
                               (bid,)).fetchone()[0]
        # ① 事项软删（主事项与子事项同表 → 一并处理）
        conn.execute('UPDATE cards SET deleted=1 WHERE board_id=? AND deleted=0', (bid,))
        # ② 子事项清单（card_subtasks）与评论/操作记录随事项失效
        conn.execute('DELETE FROM card_subtasks WHERE card_id IN '
                     '(SELECT card_id FROM cards WHERE board_id=?)', (bid,))
        # ③ 板块 / 配置 / 看板本体（板块评论/操作记录随板块一并清除，T-0188；操作记录 2026-11-13）
        conn.execute('DELETE FROM column_comments WHERE col_key IN '
                     '(SELECT col_key FROM board_columns WHERE board_id=?)', (bid,))
        conn.execute('DELETE FROM column_actions WHERE col_key IN '
                     '(SELECT col_key FROM board_columns WHERE board_id=?)', (bid,))
        conn.execute('DELETE FROM board_columns WHERE board_id=?', (bid,))
        conn.execute('DELETE FROM board_config WHERE board_id=?', (bid,))
        conn.execute('DELETE FROM boards WHERE board_id=?', (bid,))
        # ④ 清掉绑定残留：工作组绑定的看板列表（逗号分隔）里去掉该 board_id
        for r in conn.execute('SELECT id, boards FROM workgroups').fetchall():
            raw = (r['boards'] or '').strip()
            if not raw or raw == '*':
                continue
            items = [x for x in raw.split(',') if x]
            kept = [x for x in items if x != bid]
            if len(kept) != len(items):
                conn.execute('UPDATE workgroups SET boards=? WHERE id=?',
                             (','.join(kept), r['id']))
        # ⑤ 账号可见看板白名单（users.allowed_boards，'*' 表示全部 → 不动）
        for r in conn.execute('SELECT id, allowed_boards FROM users').fetchall():
            raw = (r['allowed_boards'] or '').strip()
            if not raw or raw == '*':
                continue
            items = [x for x in raw.split(',') if x]
            kept = [x for x in items if x != bid]
            if len(kept) != len(items):
                conn.execute('UPDATE users SET allowed_boards=? WHERE id=?',
                             (','.join(kept), r['id']))
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    return {'cards': n_cards, 'columns': n_cols}


@app.delete('/api/boards/{board_id}')
async def delete_board(board_id: str, username: str = Depends(require_writer),
                       request: Request = None):
    """删除**看板本身**（连同板块、事项、子事项、配置）。

    权限（2026-11-04）：看板负责人及以上（与 /api/boards 的 can_delete 能力位同口径）。
    ⚠️ 不可逆（事项为软删，可用全局备份恢复找回）。
    """
    bid = (board_id or '').strip()
    row = dbq('SELECT board_name FROM boards WHERE board_id=?', (bid,))
    if not row:
        # 兼容「仅有卡片、未登记 boards 元数据」的历史看板
        crow = dbq('SELECT board_name FROM cards WHERE board_id=? AND deleted=0 LIMIT 1', (bid,))
        if not crow:
            raise HTTPException(404, '看板不存在')
        name = crow[0]['board_name']
    else:
        name = row[0]['board_name']
    # 分级权限：删除看板 = 看板负责人及以上（min_level 显式给定，与能力位一致）
    perm_check(username, perm_chain(board_id=bid), OP_DELETE, LV_BOARD_OWNER,
               'board:' + bid, min_level=LV_BOARD_OWNER)
    # 编辑锁（2026-11-12）：看板被编辑中 → 409；其下任意事项被他人编辑中同样拒绝
    _lk = 'board:' + bid
    _fresh = _lock_oneshot(_lk, username, '看板', '删除')
    for r0 in dbq('SELECT card_id FROM cards WHERE board_id=? AND deleted=0', (bid,)):
        h = lock_mgr.who(r0['card_id'])
        if h and h != username:
            raise HTTPException(409, f'看板下有事项正被 {_lock_holder_name(h)} 编辑中，无法删除看板')
    stat = _purge_board(bid)
    audit_log(username, client_ip(request), 'board_delete', f'看板 {bid}',
              f'删除看板「{name}」（连带板块 {stat["columns"]} 个、事项 {stat["cards"]} 条）',
              'success')
    await ws_mgr.broadcast({'type': 'card_update', 'card_id': '*', 'by': username})
    if _fresh:
        _lock_release(_lk, username)
    return {'ok': True, 'board_id': bid, 'board_name': name,
            'deleted_columns': stat['columns'], 'deleted_cards': stat['cards']}


class BoardBulkDeleteReq(BaseModel):
    board_ids: List[str] = []   # 待删除的看板 id 列表


@app.post('/api/boards/bulk-delete')
def bulk_delete_boards(req: BoardBulkDeleteReq, username: str = Depends(require_admin),
                       request: Request = None):
    """批量删除看板（仅管理员）—— 连同板块、事项、子事项、配置一起清掉。

    ⚠️ 与单条删除同语义：删的是**看板本身**，不是「看板配置」。
    """
    ids = []
    for b in (req.board_ids or []):
        b = (b or '').strip()
        if b and b not in ids:
            ids.append(b)
    if not ids:
        raise HTTPException(400, '未选择任何看板')
    deleted = 0
    n_cards = n_cols = 0
    skipped = []
    for bid in ids:
        # 编辑锁（2026-11-12）：看板或其下事项被他人编辑中 → 跳过并报告（管理员批量场景不打断整批）
        if lock_mgr.who('board:' + bid):
            holder = lock_mgr.who('board:' + bid)
            if holder != username:
                skipped.append(f'{bid}（被 {_lock_holder_name(holder)} 编辑中）')
                continue
        elif any(h and h != username for h in
                 [lock_mgr.who(r['card_id']) for r in
                  dbq('SELECT card_id FROM cards WHERE board_id=? AND deleted=0', (bid,))]):
            skipped.append(f'{bid}（看板下事项正被编辑）')
            continue
        stat = _purge_board(bid)
        deleted += 1
        n_cards += stat['cards']
        n_cols += stat['columns']
    audit_log(username, client_ip(request), 'board_bulk_delete', f'{len(ids)} 个看板',
              f'删除 {deleted} 个看板（连带板块 {n_cols} 个、事项 {n_cards} 条）'
              + (f'；跳过 {len(skipped)} 个：{ "、".join(skipped) }' if skipped else ''), 'success')
    return {'ok': True, 'deleted': deleted, 'deleted_columns': n_cols,
            'deleted_cards': n_cards, 'skipped': skipped}


class CopyColumnReq(BaseModel):
    col_key: str = ''          # 源板块
    board_id: str = ''         # 归属重选：目标看板
    column_id: str = ''        # 归属重选：目标板块（该看板下可见的板块）
    column_name: str = ''      # 副本名称（留空 = 原名 +（副本））
    created_at: str = ''       # 副本创建日期（留空 = 今天）
    nature: str = ''           # 性质（留空 = 沿用原板块）
    category: str = ''         # 类别（T-209：留空 = 沿用原板块）
    year: str = ''             # 归属年份（留空 = 沿用原板块）


@app.post('/api/columns/copy')
async def copy_column(req: CopyColumnReq, username: str = Depends(require_writer),
                      request: Request = None):
    """复制板块：复制到**指定看板**（归属重选），并**连带完整复制板块下全部事项**。

    · #205ab（2026-11-18 用户需求）：复制板块时连同该板块下的**全部事项一并完整复制，
      不得遗漏** —— 主事项与子事项（cards.parent_id 层级）+ 每张卡的勾选清单
      （card_subtasks，含勾选状态/勾选人/时间与子任务层级）+ 板块配置
      （负责人/参与人/性质/归属年份/完成情况）全部随附；
      事项字段**保真复制**（状态、完成时间、创建人/创建时间、开始/截止/周数、
      负责人/参与人/描述/优先级/标签、逾期结算 overdue_days 等一律原样），
      仅重映射身份与归属：card_id 新生成、board_id / board_name / column_id /
      column_name 指向副本板块、parent_id 指向新主事项、
      copy_from 记录来源、pinned=0（置顶是**个人级**配置，真源在 user_prefs
      'pins'，不属于板块内容）。副本与原板块**不共享任何数据**（全部新 ID）。
      （#207-bis：workspace_id 不再指向副本 —— boards 级已下线，cards 级随原卡保真）
    · 不复制：评论（历史讨论 —— 与 copy_card / 看板整套复制既有口径一致）、
      个人级置顶、系统留痕（actions / audit_logs / state_history / messages）。
    · 权限三重校验：
      ① 源板块必须对当前账号可见（否则无权复制）；
      ② 目标看板必须可见且当前账号有编辑权；
      ③ 目标板块（若指定）必须对该账号可见 —— 越权板块既不可见也不可选。
    """
    text_check_field('column_copy_name', req.column_name)   # T-267i102：字数限制（前后端同源）
    if not req.col_key:
        raise HTTPException(400, '缺少源板块')
    src = dbq('SELECT * FROM board_columns WHERE col_key=?', (req.col_key,))
    if not src:
        raise HTTPException(404, '源板块不存在')
    src = dict(src[0])
    # ① 源板块可见性
    boards, columns = user_allowed(username)
    if boards is not None and src['board_id'] not in boards:
        raise HTTPException(403, '无权复制该板块')
    if columns is not None and src['column_id']:
        allowed = columns.get(src['board_id'])
        if allowed is not None and src['column_id'] not in allowed:
            raise HTTPException(403, '无权复制该板块')
    # ② 目标看板：可见 + 可编辑
    if not req.board_id:
        raise HTTPException(400, '请选择目标看板')
    check_board_access(req.board_id, username)
    # T-239：综合追加人员（无原生身份）仅可查看与评论 —— 禁止复制到综合授予看板
    if _syn_write_denied(username, board_id=req.board_id):
        raise HTTPException(403, '综合看板追加人员仅可查看与评论，如需编辑请联系负责人或管理员')
    if not dbq('SELECT board_id FROM boards WHERE board_id=?', (req.board_id,)):
        raise HTTPException(404, '目标看板不存在')
    # ③ 目标板块可见性
    if req.column_id:
        check_column_access(req.board_id, req.column_id, username)
    base_name = (req.column_name or '').strip() or (src['column_name'] + COPY_SUFFIX)
    name = _unique_copy_name(base_name,
                              lambda n: bool(dbq('SELECT col_key FROM board_columns WHERE col_key=?',
                                                 (col_key(req.board_id, n),))))
    key = col_key(req.board_id, name)
    created = (req.created_at or '').strip() or time.strftime('%Y-%m-%d %H:%M:%S')
    nature = (req.nature or src['nature'] or '日常').strip()
    _natures = _col_natures()   # T-267i395：取自维度配置
    if nature not in _natures and nature != (src['nature'] or ''):
        raise HTTPException(400, '性质只能是：%s' % '、'.join(_natures))
    # 类别（T-209）：留空 = 沿用原板块
    _cats = _col_categories()
    category = (req.category or (src['category'] if 'category' in src.keys() else '') or '').strip() or _col_default_category()
    if category not in _cats and category != (src.get('category') or ''):
        raise HTTPException(400, '类别只能是：%s' % '、'.join(_cats))
    year = _norm_year(req.year) or (src['year'] or '') or created[:4]
    new_cid = 'COL' + str(int(time.time() * 1000))
    # #205t（2026-11-18）：副本继承源板块完成情况（原缺省落表默认 'open'，状态凭空改变）
    _src_completion = (src['completion'] or '').strip() or 'progressing'
    # #205ab：板块配置完整随附 —— 负责人 / 参与人一并复制（原实现遗漏这两列）。
    # T-267i154：目标看板负责人与源板块负责人不同组时，**不复制负责人**（保持规则一致）。
    _copy_owner = (src.get('owner') or '').strip()
    _grp_removed = []
    if _copy_owner and _column_owner_reject_error(req.board_id, _copy_owner):
        _grp_removed.append(_copy_owner)
        _copy_owner = ''
    # T-267i163：副本同样保证负责人不在参与人中（静默）
    _copy_owner, _copy_parts = _excl_owner_pair(_copy_owner, src.get('participants') or '', ',')
    # ⚠️ 事务原子性：板块行与连带的事项/勾选在同一事务内，任一步失败整体回滚
    #（不会留下「空板块副本」）—— 因此这里用 conn.execute 而不是 dbe（dbe 逐句提交）
    conn = get_conn()
    copied_cards = copied_subtasks = 0
    try:
        conn.execute(
            'INSERT INTO board_columns (col_key, column_id, board_id, column_name, created_at,'
            ' creator, nature, category, year, pinned, copy_from, completion, owner, participants,'
            ' description, due_date, overdue_days)'
            ' VALUES (?,?,?,?,?,?,?,?,?,0,?,?,?,?,?,?,?)',
            (key, new_cid, req.board_id, name, created, username, nature, category, year, src['col_key'],
             _src_completion, _copy_owner, _copy_parts,
             src.get('description') or '', src.get('due_date') or '', src.get('overdue_days')))
        # #205ab-cis（用户反馈「板块的待办和截止时间没有一并复制」）：板块行补随附
        # description（板块说明）/ due_date（截止时间/倒计时）/ overdue_days（逾期结算，T-191j）
        copied_cards, copied_subtasks, copied_wp = _deep_copy_column_cards(
            src, req.board_id, name, new_cid)
        conn.commit()
    except Exception:
        try:
            conn.rollback()
        except Exception:
            pass
        raise
    log_action('__column__', username, 'copy', f'复制板块 {name}（含事项 {copied_cards} 条、勾选 {copied_subtasks} 条、每周进展 {copied_wp} 条）')
    audit_log(username, client_ip(request), 'column_copy', f'板块 {src["col_key"]}',
              f'复制板块「{src["column_name"]}」→「{name}」（目标看板 {req.board_id}，'
              f'连带事项 {copied_cards} / 勾选 {copied_subtasks} / 每周进展 {copied_wp}）', 'success')
    await ws_mgr.broadcast({'type': 'card_update', 'card_id': '*', 'by': username})
    return {'ok': True, 'col_key': key, 'column_id': new_cid, 'column_name': name,
            'board_id': req.board_id, 'copy_from': src['col_key'],
            'created_at': created, 'creator': username, 'nature': nature, 'category': category, 'year': year,
            'copied_cards': copied_cards, 'copied_subtasks': copied_subtasks, 'copied_week_progress': copied_wp,
            'group_removed': _account_names(_grp_removed)}   # T-267i154：跨组负责人未复制


def _topo_order_cards(cards):
    """卡片按层级拓扑排序：主卡在前，子卡逐波后置 —— 保证插入时 parent_id 重映射一定就绪。

    ⚠️ 不能用 ORDER BY card_id：存量 id 格式混杂（TAPD 迁移 '116…' / 系统新建 'CD…'/'NC…'
    等多代格式），字典序不保证「父先于子」—— 孙卡 id 若排在子卡前，重映射时
    card_id_map 里还没有它的 parent → parent_id 落空 → 层级断裂（#205ab-bis）。
    parent 不在本集合的孤儿卡（异常数据）视同顶层插入。"""
    ids = {c['card_id'] for c in cards}
    out, seen = [], set()
    wave = [c for c in cards if not (c.get('parent_id') or '') or c['parent_id'] not in ids]
    while wave:
        for c in wave:
            seen.add(c['card_id'])
            out.append(c)
        wave = [c for c in cards
                if c['card_id'] not in seen and (c.get('parent_id') or '') in seen]
    out += [c for c in cards if c['card_id'] not in seen]   # 兜底：环等异常 → 按顶层插入
    return out


def _deep_copy_column_cards(src_col, dst_board_id, dst_col_name, dst_column_id):
    """#205ab：板块复制的正文部分 —— 该板块下全部事项（主 + 子层级）+ 勾选清单。

    保真口径（用户需求「完整复制、不得遗漏，副本与原板块完全一致」）：
      · cards **全字段原样**（含状态/完成时间/创建人/创建时间/日期/周数/逾期结算），
        仅重映射：card_id 新生成（CPC 前缀）、board_id / board_name / column_id /
        column_name 指向副本、parent_id 指向新主事项（保持主→子结构）、
        copy_from 记录来源、pinned=0（置顶真源在 user_prefs 'pins'，个人级不随附）。
        （#207-bis：workspace_id 随原卡保真，不再指向副本 —— boards 级已下线）
      · card_subtasks 全量复制：title / done / sort / done_by / done_at /
        created_by / created_at 原样；子任务层级（parent_id）按新 id 重映射。
      · 兼容存量：cards 可能存在 column_id 为空、仅靠 column_name 归属的旧数据
        （OR 条件双匹配；col_key=board::name 保证看板内板块名唯一，不会误捞）。
    返回 (复制的事项数, 复制的勾选数)。
    """
    dst_board_name = ''
    _b = dbq('SELECT board_name FROM boards WHERE board_id=?', (dst_board_id,))
    if _b:
        dst_board_name = _b[0]['board_name'] or ''
    now = time.strftime('%Y-%m-%d %H:%M:%S')
    stamp = str(int(time.time() * 1000))
    conn = get_conn()
    src_cards = [dict(r) for r in dbq(
        "SELECT * FROM cards WHERE board_id=? AND deleted=0"
        " AND (column_id=? OR (column_id='' AND column_name=?))"
        ' ORDER BY card_id', (src_col['board_id'], src_col.get('column_id') or '', src_col['column_name']))]
    # ⚠️ #205ab-bis（用户反馈「子事项未同步复制」）：存量子事项的 column_id 与
    # column_name **可能双双为空**（TAPD 迁移真实数据 10 条里 8 条如此，界面靠
    # parent_id 挂载展示）→ 仅按 column 字段捞卡会**整批漏掉子事项**。
    # 修复：在板块匹配的基础上，按 parent_id **逐层把全部后代捞入**（去重）。
    collected = {c['card_id']: c for c in src_cards}
    frontier = list(collected.keys())
    while frontier:
        marks = ','.join('?' * len(frontier))
        kids = [dict(r) for r in dbq(
            'SELECT * FROM cards WHERE deleted=0 AND parent_id IN (%s)' % marks, frontier)]
        frontier = []
        for k in kids:
            if k['card_id'] not in collected:
                collected[k['card_id']] = k
                frontier.append(k['card_id'])
    # 拓扑序插入：父卡一定先于子卡就位（card_id 字典序不可靠，见 _topo_order_cards）
    ordered = _topo_order_cards(list(collected.values()))
    card_id_map = {}          # 原 card_id → 新 card_id
    # 身份与归属字段重映射；其余字段保真原样
    REMAP = {'card_id': None, 'board_id': dst_board_id, 'board_name': dst_board_name,
             'column_id': dst_column_id, 'column_name': dst_col_name,
             'parent_id': '', 'copy_from': '', 'pinned': 0}
    for i, c in enumerate(ordered):
        orig_cid = c['card_id']
        new_cid = 'CPC' + stamp + str(i)
        vals = {}
        for k, v in c.items():
            if k in REMAP:
                continue
            vals[k] = v
        vals.update(REMAP)
        vals['card_id'] = new_cid
        vals['copy_from'] = orig_cid
        vals['parent_id'] = card_id_map.get(c.get('parent_id') or '', '')
        for _k in ('owner', 'cc'):                     # T-267i430：整看板复制也存账号
            if vals.get(_k):
                vals[_k] = _p_accs(vals[_k])
        cols = list(vals.keys())
        marks = ','.join('?' * len(cols))
        conn.execute('INSERT INTO cards (%s) VALUES (%s)' % (','.join(cols), marks),
                     [vals[k] for k in cols])
        card_id_map[orig_cid] = new_cid
    # ── 勾选清单：全量复制 + 子任务层级重映射 ──
    copied_subtasks = 0
    orig_ids = list(card_id_map.keys())
    if orig_ids:
        marks = ','.join('?' * len(orig_ids))
        src_subs = [dict(r) for r in dbq(
            'SELECT * FROM card_subtasks WHERE card_id IN (%s) ORDER BY id' % marks, orig_ids)]
        sub_id_map = {}       # 原子任务 id → 新 id
        pending_parents = []  # (新子任务 id, 原上级子任务 id)
        for s in src_subs:
            cur = conn.execute(
                'INSERT INTO card_subtasks (card_id, title, done, sort, done_by, done_at,'
                ' created_by, parent_id, created_at) VALUES (?,?,?,?,?,?,?,0,?)',
                (card_id_map.get(s['card_id'], ''), s['title'] or '', s['done'] or 0,
                 s['sort'] or 0, s['done_by'] or '', s['done_at'] or '',
                 s['created_by'] or '', s['created_at'] or ''))
            sub_id_map[s['id']] = cur.lastrowid
            if s['parent_id']:
                pending_parents.append((cur.lastrowid, s['parent_id']))
        for new_sid, old_pid in pending_parents:
            conn.execute('UPDATE card_subtasks SET parent_id=? WHERE id=?',
                         (sub_id_map.get(old_pid, 0), new_sid))
        copied_subtasks = len(src_subs)
    # ── 每周进展：随事项一并复制（T-234 2026-11-25 用户需求6：card_week_progress 不得遗漏）──
    copied_wp = 0
    if orig_ids:
        marks = ','.join('?' * len(orig_ids))
        for r in dbq('SELECT card_id, week, content, updated_by, updated_at FROM card_week_progress '
                     'WHERE card_id IN (%s) ORDER BY card_id, week' % marks, orig_ids):
            conn.execute(
                'INSERT INTO card_week_progress (card_id, week, content, updated_by, updated_at) '
                'VALUES (?,?,?,?,?)',
                (card_id_map.get(r['card_id'], ''), r['week'] or '', r['content'] or '',
                 r['updated_by'] or '', r['updated_at'] or ''))
            copied_wp += 1
    conn.commit()
    return len(card_id_map), copied_subtasks, copied_wp


class CopyCardReq(BaseModel):
    card_id: str = ''          # 源事项（主事项或子事项）
    board_id: str = ''         # 归属重选：目标看板
    column_id: str = ''        # 归属重选：目标板块
    column_name: str = ''      # 目标板块名（随目标板块带出）
    parent_id: str = ''        # 归属重选：目标主事项（复制**子事项**时必填）
    card_name: str = ''        # 副本标题（留空 = 原标题 +（副本））
    week_no: str = ''          # 副本周数（留空 = 按副本创建日期计算）


# 复制时随附的业务字段（运行时状态字段一律重置，不复制）
CARD_COPY_FIELDS = ['owner', 'cc', 'follower', 'begin', 'due', 'description', 'priority',
                     'label', 'entity_type', 'cover_setted', 'cover_info', 'b_sort',
                     'column_sort', 'board_status', 'board_creator', 'workspace_id']


def _deep_copy_board_content(src_board_id, new_board_id, new_board_name, username):
    """看板**整套复制**的正文部分（2026-11-03）：板块 + 事项 + 子事项。

    返回 (板块数, 事项数, 跨组未复制的负责人账号列表)。
    T-267i154：副本看板负责人 = 操作者；源板块负责人若与其不同组 → 不复制负责人
    （group_removed 回传供前端提示，规则与板块创建/改派校验一致）。

    口径与既有 copy_column / copy_card 保持一致：
      · 板块：col_key = board_id::column_name → 新板块用新 board_id 前缀；
        归属年份 / 性质 / 负责人 / 参与人随附。
      · 事项：主事项与子事项都复制；**子事项的 parent_id 指向新主事项**，
        保持「主 → 子」结构；状态重置为未完成，创建人/时间重置为当前账号与当前时间。
      · copy_from 记录来源，便于溯源。
    """
    now = time.strftime('%Y-%m-%d %H:%M:%S')
    conn = get_conn()
    stamp = str(int(time.time() * 1000))
    # ── ① 板块 ──
    src_cols = [dict(r) for r in dbq(
        'SELECT * FROM board_columns WHERE board_id=? ORDER BY id', (src_board_id,))]
    col_id_map = {}          # 原 column_id → 新 column_id
    key_map = {}             # 原 col_key → 新 col_key
    _grp_removed = []        # T-267i154：跨组板块负责人随复制清空
    for i, c in enumerate(src_cols):
        new_cid = 'COLD' + stamp + str(i)
        new_key = new_board_id + '::' + c['column_name']
        # T-267i154：副本看板负责人 = 操作者；源板块负责人若与其不同组 → 不复制负责人
        _co = (c.get('owner') or '').strip()
        if _co and _column_owner_reject_error(new_board_id, _co):
            _grp_removed.append(_co)
            _co = ''
        _co, _cparts = _excl_owner_pair(_co, c.get('participants') or '', ',')   # T-267i163
        conn.execute(
            'INSERT INTO board_columns (col_key, column_id, board_id, column_name, created_at,'
            ' creator, nature, category, pinned, year, copy_from, owner, participants, completion,'
            ' description, due_date, overdue_days)'
            ' VALUES (?,?,?,?,?,?,?,0,?,?,?,?,?,?,?,?,?)',
            (new_key, new_cid, new_board_id, c['column_name'], c['created_at'],
             username, c['nature'], c['category'], c['year'], c['col_key'],
             _co, _cparts,
             (c.get('completion') or '').strip() or 'progressing',
             c.get('description') or '', c.get('due_date') or '', c.get('overdue_days')))
        col_id_map[c['column_id']] = new_cid
        key_map[c['col_key']] = new_key
    # ── ② 事项（主事项 + 子事项）──
    # ⚠️ cards 表**没有 id 列**（主键是 card_id）→ ORDER BY card_id
    src_cards = [dict(r) for r in dbq(
        'SELECT * FROM cards WHERE board_id=? AND deleted=0 ORDER BY card_id', (src_board_id,))]
    card_id_map = {}         # 原 card_id → 新 card_id
    # #205ab-bis：插入顺序改拓扑序（card_id 字典序在混合 id 格式下不保证父先于子）
    ordered = _topo_order_cards(src_cards)
    for i, c in enumerate(ordered):
        new_cid = 'CDP' + stamp + str(i)
        new_col_id = col_id_map.get(c['column_id'], '')
        new_col_name = c['column_name']
        # 新板块名：从 col_key 反查（原 col_key = board::name）
        src_key = src_board_id + '::' + (c['column_name'] or '')
        new_key = key_map.get(src_key, '')
        if new_key and '::' in new_key:
            new_col_name = new_key.split('::', 1)[1]
        new_parent = card_id_map.get(c.get('parent_id') or '', '')
        vals = {
            'card_id': new_cid,
            'board_id': new_board_id,
            'board_name': new_board_name,
            'column_id': new_col_id,
            'column_name': new_col_name,
            'workspace_id': c.get('workspace_id') or '',   # cards 级 TAPD 源字段：随原卡继承（#207-bis boards 级已下线）
            'card_name': c['card_name'],
            'status': 'todo',
            'status_name': '未完成',
            'creator': username,
            'created': now,
            'modified': now,
            'completed': '',
            'b_sort': c.get('b_sort') or '',
            'entity_type': c.get('entity_type') or '',
            'cover_setted': c.get('cover_setted') or '',
            'cover_info': c.get('cover_info') or '',
            'is_filed': c.get('is_filed') or '',
            'created_from': c.get('created_from') or '',
            'date_status': c.get('date_status') or '',
            'due_time_ux': c.get('due_time_ux') or '',
            'begin_date_status': c.get('begin_date_status') or '',
            'begin_time_ux': c.get('begin_time_ux') or '',
            'comments': '',
            'column_sort': c.get('column_sort') or '',
            'board_status': c.get('board_status') or '',
            'board_creator': c.get('board_creator') or '',
            'parent_id': new_parent,
            'version': 0,
            'deleted': 0,
            'pinned': 0,
            'week_no': c.get('week_no') or '',
            'copy_from': c['card_id'],
        }
        for f in CARD_COPY_FIELDS:
            vals[f] = c.get(f) or ''
        # T-267i163：副本同样保证负责人不在参与人中（静默）
        vals['owner'], vals['cc'] = _excl_owner_pair(vals.get('owner') or '', vals.get('cc') or '', ';')
        cols = list(vals.keys())
        marks = ','.join('?' * len(cols))
        conn.execute('INSERT INTO cards (%s) VALUES (%s)' % (','.join(cols), marks),
                     [vals[k] for k in cols])
        card_id_map[c['card_id']] = new_cid
    # ── 每周进展：随事项一并复制（T-234 2026-11-25 用户需求6：card_week_progress 不得遗漏）──
    if card_id_map:
        _oids = list(card_id_map.keys())
        _marks = ','.join('?' * len(_oids))
        for r in dbq('SELECT card_id, week, content, updated_by, updated_at FROM card_week_progress '
                     'WHERE card_id IN (%s) ORDER BY card_id, week' % _marks, _oids):
            conn.execute(
                'INSERT INTO card_week_progress (card_id, week, content, updated_by, updated_at) '
                'VALUES (?,?,?,?,?)',
                (card_id_map.get(r['card_id'], ''), r['week'] or '', r['content'] or '',
                 r['updated_by'] or '', r['updated_at'] or ''))
    return len(col_id_map), len(card_id_map), _grp_removed


@app.post('/api/cards/copy')
async def copy_card(req: CopyCardReq, username: str = Depends(require_writer),
                    request: Request = None):
    """复制主事项 / 子事项：生成一份**全新记录**，并重新选择上级归属。

    · 副本与原记录不共享任何数据（新的 card_id，字段独立）；
    · 归属重选：目标看板 + 目标板块；**复制子事项时还必须重新选择所属主事项**；
    · 权限：源事项必须可见；目标看板 / 目标板块 / 目标主事项必须在当前账号的
      可见范围内，且当前账号具备编辑权 —— 越权数据不可见也不可选；
    · 副本的状态重置为「未完成」，创建人 / 创建时间重置为当前账号与当前时间，
      置顶、编辑锁、评论与子事项目录均不复制。
    """
    if not req.card_id:
        raise HTTPException(400, '缺少源事项')
    src = dbq('SELECT * FROM cards WHERE card_id=? AND deleted=0', (req.card_id,))
    if not src:
        raise HTTPException(404, '源事项不存在或已删除')
    src = dict(src[0])
    # ① 源事项可见性（check_card_access 内部同时校验看板可见性与存在性）
    check_card_access(req.card_id, username)
    # ② 目标看板：可见 + 可编辑
    if not req.board_id:
        raise HTTPException(400, '请选择目标看板')
    check_board_access(req.board_id, username)
    # T-239：综合追加人员（无原生身份）仅可查看与评论 —— 禁止复制到综合授予看板
    if _syn_write_denied(username, board_id=req.board_id):
        raise HTTPException(403, '综合看板追加人员仅可查看与评论，如需编辑请联系负责人或管理员')
    # ③ 目标板块可见性
    if req.column_id:
        check_column_access(req.board_id, req.column_id, username)
    # ④ 层级：主事项 → 主事项；子事项 → 子事项（必须重新选择所属主事项）
    is_sub = bool(src.get('parent_id'))
    parent_id = ''
    if is_sub:
        if not req.parent_id:
            raise HTTPException(400, '复制子事项必须重新选择所属主事项')
        prow = dbq('SELECT * FROM cards WHERE card_id=? AND deleted=0', (req.parent_id,))
        if not prow:
            raise HTTPException(404, '目标主事项不存在或已删除')
        prow = dict(prow[0])
        if prow.get('parent_id'):
            raise HTTPException(400, '目标主事项不能是子事项')
        boards, columns = user_allowed(username)
        if not perm_pass(prow, boards, columns):
            raise HTTPException(403, '目标主事项不可见')
        parent_id = req.parent_id
    name = (req.card_name or '').strip() or (src['card_name'] + COPY_SUFFIX)
    if not name:
        raise HTTPException(400, '事项标题不能为空')
    now = time.strftime('%Y-%m-%d %H:%M:%S')
    new_id = 'NC' + str(int(time.time() * 1000))
    vals = {k: src.get(k, '') for k in CARD_COPY_FIELDS}
    # 目标归属
    vals['board_id'] = req.board_id
    bmeta = dbq('SELECT board_name FROM boards WHERE board_id=?', (req.board_id,))
    if bmeta:
        vals['board_name'] = bmeta[0]['board_name']
    else:
        cmeta = dbq('SELECT board_name FROM cards WHERE board_id=? AND deleted=0 LIMIT 1', (req.board_id,))
        vals['board_name'] = cmeta[0]['board_name'] if cmeta else req.board_id
    vals['column_id'] = req.column_id or ''
    vals['column_name'] = req.column_name or ''
    # 运行时字段重置
    vals['card_id'] = new_id
    vals['card_name'] = name
    vals['status'] = 'progressing'   # #205n：复制出的新事项默认「进行中」
    vals['status_name'] = '进行中'
    vals['creator'] = username
    vals['created'] = now
    vals['modified'] = ''
    vals['completed'] = ''
    vals['parent_id'] = parent_id
    # 范围剔除（2026-11-17 用户要求）：复制也必须守住选人层级——
    # 主事项副本 ⊆ 目标板块（缺省看板）负责人+参与人 ∩ 部门池；
    # 子事项副本 ⊆ **目标主事项**的负责人+参与人（parentCardPool 同口径）。
    # cards 存姓名：板块池经账号映射比对，父名单直接姓名比对；池外除名。
    _removed_copy = []
    try:
        for _k in ('owner', 'cc'):                     # T-267i430：复制也统一存账号
            if vals.get(_k):
                vals[_k] = _p_accs(vals[_k])
        if is_sub and parent_id:
            _alw = _parent_card_allowed_names(parent_id)
            _alw_names = {_p_acc_tok(x) for x in _alw}   # 账号空间
        elif not is_sub:
            _alw = _card_allowed_accounts(req.board_id, str(req.column_id or ''), username,
                                          column_name=str(req.column_name or ''))
            _alw_names = None if _alw is None else set(_alw)
        else:
            _alw_names = None
        if _alw_names is not None:
            for _k in ('owner', 'cc'):
                if vals.get(_k):
                    _vals = _people_split(vals[_k])
                    _kept = [x for x in _vals if x in _alw_names]
                    _removed_copy += [x for x in _vals if x not in _alw_names]
                    vals[_k] = ';'.join(_kept)
    except Exception:
        _removed_copy = []        # 池计算异常不阻断复制（fail-open）
    vals['version'] = 1
    vals['deleted'] = 0
    vals['pinned'] = 0
    vals['copy_from'] = src['card_id']
    # 周数：默认按**开始日期**（空回退副本创建日期）所在自然周，可手动指定
    vals['week_no'] = _norm_weeks(req.week_no) or week_label(vals.get('begin') or now)
    cols = [k for k in CARD_FIELDS if k in vals]
    dbe(f'INSERT INTO cards ({",".join(cols)}) VALUES ({",".join("?"*len(cols))})',
        [vals[k] for k in cols])
    # 每周进展随事项复制（T-234 2026-11-25 用户需求6：card_week_progress 不得遗漏）
    _wp_rows = dbq('SELECT week, content, updated_by, updated_at FROM card_week_progress '
                   'WHERE card_id=? ORDER BY week', (src['card_id'],))
    for r in _wp_rows:
        dbe('INSERT INTO card_week_progress (card_id, week, content, updated_by, updated_at) '
            'VALUES (?,?,?,?,?)', (new_id, r['week'] or '', r['content'] or '',
                                   r['updated_by'] or '', r['updated_at'] or ''))
    # 目标板块的元信息登记（目标看板下该板块可能尚未登记）
    if vals['column_name'] and not parent_id:
        ensure_column(req.board_id, vals['column_name'], vals['column_id'], username, now)
    log_action(new_id, username, 'copy', f'复制自 {src["card_id"]}')
    audit_log(username, client_ip(request), 'card_copy', f'事项 {src["card_id"]}',
              f'复制事项「{src["card_name"]}」→「{name}」（目标看板 {req.board_id}'
              + (f'，目标主事项 {parent_id}' if parent_id else '') + '）', 'success')
    await ws_mgr.broadcast({'type': 'card_create', 'card_id': new_id,
        'board_id': req.board_id, 'by': username}, exclude=username)
    return {'ok': True, 'card_id': new_id, 'card_name': name, 'board_id': req.board_id,
            'column_id': vals['column_id'], 'column_name': vals['column_name'],
            'parent_id': parent_id, 'week_no': vals['week_no'], 'copy_from': src['card_id'],
            'removed': _account_names(_removed_copy)}


@app.get('/api/boards/{board_id}/columns')
def board_columns_list(board_id: str, username: str = Depends(require_auth)):
    """某看板下**当前账号可见**的板块清单（复制弹窗选目标板块用）。

    可见性口径与 /api/cards 返回的板块列表完全一致（visible_columns），
    因此**越权板块既不会出现在选项里，也不可能被提交**。
    """
    boards, columns = user_allowed(username)
    if boards is not None and board_id not in boards:
        raise HTTPException(403, '无权访问该看板')
    counts = {}
    # ⚠️ 计数必须按**可见范围**统计 —— 否则越权板块的条数会随 counts 下发
    #    （虽然 visible_columns 会把越权板块过滤掉，但数据仍出了服务端）。
    #    口径与 /api/cards 完全一致：filter_rows 走看板级 + 板块级两级权限。
    for r in filter_rows(dbq("SELECT board_id, column_id, column_name, status FROM cards"
                             " WHERE deleted=0 AND board_id=?", (board_id,)), boards, columns):
        k = col_key(board_id, r['column_name'])
        n, dn = counts.get(k, (0, 0))
        counts[k] = (n + 1, dn + (1 if r['status'] == 'done' else 0))
    out = visible_columns(username, boards, columns, board_id, counts)
    return {'columns': out}


def _delete_card_core(card_id: str, username: str, request=None) -> int:
    """删除单卡核心逻辑（校验 + 级联软删）。成功返回连带子事项数，失败抛 HTTPException。
    供单条删除（#161 批量删除复用同一套校验/级联）共用。

    校验顺序（T-198）：① 存在性 → ② 身份（perm 内核 OP_DELETE ≥ 事项负责人：
    事项负责人/上级板块负责人/上级看板负责人/架构负责人；参与人 403）
    → ③ 可见性（仅能删除**自己可见**的事项——事项身份不豁免板块层过滤，
    隐藏板块下的卡片即使负责人也 403）→ ④ 编辑锁。
    ⚠️ 锁在全部校验通过后才认领，且失败路径必须释放 —— 否则一次 403 会把锁
    泄漏到超时，阻塞包括管理员在内的后续删除（T-198 实测踩坑）。
    """
    cur_row = dbq('SELECT board_id, column_id FROM cards WHERE card_id=? AND deleted=0', (card_id,))
    if not cur_row:
        raise HTTPException(404, '卡片不存在或已删除')
    # T-267i394（用户 2026-12-14）：**删除收束为管理员专属** —— 非管理员一律禁止删除事项
    if not is_admin(username) and username != SUPER_ADMIN:
        raise HTTPException(403, '仅管理员可删除事项')
    # T-267i390：结存板块下的事项不可删除（终态冻结）
    _sl = dbq('SELECT sealed FROM board_columns WHERE board_id=? AND column_id=?',
              (cur_row[0]['board_id'], cur_row[0]['column_id'] or ''))
    if _sl and (_sl[0]['sealed'] or 0):
        raise HTTPException(403, '该事项所属板块已结存（终态），不可删除；如需操作请先在【结存】中解封')
    _clr = dbq('SELECT closed FROM cards WHERE card_id=?', (card_id,))
    if _clr and (_clr[0]['closed'] or 0):
        raise HTTPException(403, '该事项已关闭（终态），不可删除；如需删除请先【开启】')
    # T-239：综合追加人员（无原生身份）仅可查看与评论 —— 禁止删除
    if _syn_write_denied(username, card_id=card_id):
        raise HTTPException(403, '综合看板追加人员仅可查看与评论，如需编辑请联系负责人或管理员')
    # ② 分级权限（2026-11-02）：删除事项 = 事项负责人及以上
    # ⚠️ 权限内核先于可见性校验（见 update_card 的同款说明）
    perm_check(username, perm_chain(card_id=card_id),
               OP_DELETE, LV_CARD_OWNER, 'card:' + card_id)
    # ③ T-198 删除可见性约束：仅能删除**自己可见**的事项（列表展示过滤同口径）——
    #   事项身份不豁免板块层过滤：事项负责人对其不可见板块下的卡片同样 403
    #  （末级用户口径：必须是该事项的负责人**且**事项可见才能删）。
    check_card_access(card_id, username)
    check_board_access(cur_row[0]['board_id'], username)
    # ④ 编辑锁（2026-11-12 check→acquire）：他人正编辑（弹窗持锁）→ 409
    _lock_oneshot(card_id, username, '卡片', '删除')
    try:
        res = dbe('UPDATE cards SET deleted=1 WHERE card_id=? AND deleted=0', (card_id,))
        if res.rowcount == 0:
            raise HTTPException(404, '卡片不存在或已删除')
        # 级联：删除子事项（递归，含孙级）及其待办任务
        # ⚠️ 原查询带 parent_id!=card_id 条件，恰好把**直接子事项**排除在图之外，
        #    导致级联永远传播不到子事项（历史 bug，#161 修复）：改为全量取图。
        allsubs = dbq('SELECT card_id, parent_id FROM cards WHERE deleted=0')
        byid = {r['card_id']: (r['parent_id'] or 0) for r in allsubs}
        victims = {card_id}
        changed = True
        while changed:
            changed = False
            for cid, pid in byid.items():
                if pid in victims and cid not in victims:
                    victims.add(cid)
                    changed = True
        victims.discard(card_id)
        for sid in victims:
            dbe('UPDATE cards SET deleted=1 WHERE card_id=?', (sid,))
            dbe('DELETE FROM card_subtasks WHERE card_id=?', (sid,))
        dbe('DELETE FROM card_subtasks WHERE card_id=?', (card_id,))
    except Exception:
        _lock_release(card_id, username)   # 失败路径必须释放（T-198 实测：泄漏阻塞后续删除）
        raise
    # ⚠️ #162 修订（用户明确）：删除事项**不再连带删除空板块** ——
    #    原这里调用 cleanup_empty_columns_and_boards()，把删空了的板块整个物理删掉，
    #    导致「批量删除勾选」误删板块 + 空板块无法显示。空板块按需求**保留展示**，
    #    其清理改为显式动作（板块筛选栏【操作 ▾ → 清空无事项板块】，看板负责人及以上）。
    log_action(card_id, username, 'delete', f'subitems={len(victims)}')
    audit_log(username, client_ip(request), 'delete', f'卡片 {card_id}',
              f'删除卡片（含 {len(victims)} 个子事项）', 'success')
    lock_mgr.release(card_id, username)
    return len(victims)


@app.delete('/api/cards/{card_id}')
async def delete_card(card_id: str, username: str = Depends(require_writer), request: Request = None):
    n = _delete_card_core(card_id, username, request)
    await ws_mgr.broadcast({'type': 'card_delete', 'card_id': card_id,
        'by': username}, exclude=username)
    return {'ok': True}


class BatchDeleteReq(BaseModel):
    card_ids: list = []


@app.post('/api/cards/batch-delete')
async def batch_delete_cards(req: BatchDeleteReq, username: str = Depends(require_writer),
                             request: Request = None):
    """批量删除勾选事项（#161）。

    服务端**逐卡校验**（存在性 / 权限 / 编辑锁）后删除 —— 客户端预校验之外的第二道
    并发防线：他人已抢先删除、权限变化的卡各自记入 failed，不影响其余。
    级联：主事项连带子事项软删；随后一次性广播。
    """
    if not is_admin(username) and username != SUPER_ADMIN:
        raise HTTPException(403, '仅管理员可删除事项')   # T-267i394：删除收束
    ids = []
    for x in (req.card_ids or []):
        s = (x or '').strip()
        if s and s not in ids:
            ids.append(s)
    if not ids:
        raise HTTPException(400, '未勾选任何事项')
    deleted, failed = [], []
    for cid in ids:
        try:
            n = _delete_card_core(cid, username, request)
            deleted.append({'card_id': cid, 'subitems': n})
        except HTTPException as e:
            failed.append({'card_id': cid, 'reason': e.detail})
        except Exception as e:
            failed.append({'card_id': cid, 'reason': str(e)})
    if deleted:
        audit_log(username, client_ip(request), 'delete', '批量删除事项',
                  f'批量删除 {len(deleted)} 个事项'
                  + (f'（{len(failed)} 个失败：已删除/无权限/被锁定）' if failed else ''),
                  'success')
        await ws_mgr.broadcast({'type': 'card_delete', 'card_id': '*', 'by': username})
    return {'ok': True, 'deleted': deleted, 'failed': failed}


# ---------------- API：锁 ----------------
@app.post('/api/cards/{card_id}/lock')
async def lock_card(card_id: str, username: str = Depends(require_writer), request: Request = None):
    ok, holder, _fresh = lock_mgr.acquire(card_id, username)
    if not ok:
        raise HTTPException(409, f'卡片已被 {_lock_holder_name(holder)} 编辑中')
    audit_log(username, client_ip(request), 'lock', f'卡片 {card_id}', '锁定编辑', 'success')
    await ws_mgr.broadcast({'type': 'lock', 'card_id': card_id, 'by': username})
    return {'ok': True}

@app.post('/api/cards/{card_id}/unlock')
async def unlock_card(card_id: str, username: str = Depends(require_writer), request: Request = None):
    if lock_mgr.release(card_id, username):
        audit_log(username, client_ip(request), 'unlock', f'卡片 {card_id}', '解锁编辑', 'success')
        await ws_mgr.broadcast({'type': 'unlock', 'card_id': card_id, 'by': username})
    return {'ok': True}

@app.post('/api/cards/{card_id}/heartbeat')
def heartbeat(card_id: str, username: str = Depends(require_writer)):
    lock_mgr.heartbeat(card_id, username)
    return {'ok': True}

# ---------------- 通用编辑锁端点（2026-11-12）----------------
# 一个可编辑事项一把锁：板块/看板/架构/成员/账号/通知等资源的编辑弹窗
# 用这套端点认领/续约/释放锁；key 见 LockManager 顶部注释的资源 key 表。
#
# ⚠️ key 经**请求体 / 查询串**传递（不走路径段）——2026-11-12 修复：
#    col_key = board_id::column_name，真实库 83% 的板块名含全角括号/斜杠/点等字符，
#    旧路径式端点 /api/locks/{key}/... 有两层故障：
#    ① 旧字符白名单 [\w\-:] 拒绝全角括号等 → 400「非法的锁资源标识」；
#    ② col_key 含 / 时 encodeURIComponent 的 %2F 被服务器解码回 /，
#       路径段被切碎 → 404（连校验层都到不了）。
#    白名单改为「前缀白名单 + 任意非控制字符 + 长度上限」——key 由服务端按
#    数据库主键/名称生成，本就不是自由用户输入，字符级白名单只会误伤真实数据。
import re as _re
_LOCK_KEY_RE = _re.compile(r'^(card|board|column|org|team|user|notice|dept|week_progress):[^\x00-\x1f]{1,180}$')

def _check_lock_key(key: str):
    if not _LOCK_KEY_RE.match(key or ''):
        raise HTTPException(400, '非法的锁资源标识')

class LockKeyReq(BaseModel):
    key: str

@app.get('/api/locks/holder')
def lock_holder(key: str = '', username: str = Depends(require_auth)):
    """查询某资源的锁持有者（显示名；None=无锁）。key 走查询串（col_key 可含 / 等字符）。"""
    _check_lock_key(key)
    return {'ok': True, 'locked_by': lock_mgr.who(key), 'locked_by_name': lock_mgr.who_name(key)}

@app.post('/api/locks/acquire')
async def acquire_lock(req: LockKeyReq, username: str = Depends(require_writer), request: Request = None):
    """编辑弹窗打开时认领编辑锁；他人持有 → 409（姓名提示）。"""
    key = (req.key or '').strip()
    _check_lock_key(key)
    ok, holder, _fresh = lock_mgr.acquire(key, username)
    if not ok:
        raise HTTPException(409, f'已被 {_lock_holder_name(holder)} 编辑中，请稍后再试')
    audit_log(username, client_ip(request), 'lock', key, '锁定编辑', 'success')
    # 实时提示（T-0184）：架构树等界面据此显示行内 🔒 提示（避免用 'lock' 类型——
    # 那是事项锁的专用消息，前端会触发整页 reload）
    await ws_mgr.broadcast({'type': 'edit_lock', 'key': key, 'by': username})
    return {'ok': True, 'locked_by': username, 'locked_by_name': _lock_holder_name(username)}

@app.post('/api/locks/heartbeat')
def lock_beat(req: LockKeyReq, username: str = Depends(require_writer)):
    key = (req.key or '').strip()
    _check_lock_key(key)
    lock_mgr.heartbeat(key, username)
    return {'ok': True}


@app.post('/api/locks/takeover')
async def takeover_lock(req: LockKeyReq, username: str = Depends(require_writer), request: Request = None):
    """显式接管编辑锁（T-267i244-quater，用户 2026-12-09）。

    场景：看板保存时提示「已被 X 编辑中」——对方可能只是开着弹窗没在改，或是上次会话
    留下的僵尸锁。前端二次确认后调用本接口强制接管，再继续保存。
    仅支持 `board:<board_id>`，且必须有该看板的编辑权（管理员 / 看板负责人及以上）。
    """
    key = (req.key or '').strip()
    _check_lock_key(key)
    if not key.startswith('board:'):
        raise HTTPException(400, '该资源不支持接管')
    bid = key.split(':', 1)[1]
    if not dbq('SELECT 1 FROM boards WHERE board_id=? LIMIT 1', (bid,)):
        raise HTTPException(404, '看板不存在')
    perm_check(username, perm_chain(board_id=bid), OP_UPDATE, LV_BOARD_OWNER, key)
    prev = lock_mgr.who(key)
    lock_mgr.acquire(key, username, force=True)
    audit_log(username, client_ip(request), 'lock_takeover', key,
              f'接管编辑锁（原持有者：{_lock_holder_name(prev) if prev else "无"}）', 'success')
    await ws_mgr.broadcast({'type': 'edit_lock', 'key': key, 'by': username})
    return {'ok': True, 'locked_by': username, 'prev': prev,
            'prev_name': _lock_holder_name(prev) if prev else ''}

@app.post('/api/locks/release')
async def release_lock(req: LockKeyReq, username: str = Depends(require_writer), request: Request = None):
    """编辑弹窗关闭/保存后释放编辑锁（仅持有者本人可释放）。"""
    key = (req.key or '').strip()
    _check_lock_key(key)
    if lock_mgr.release(key, username):
        audit_log(username, client_ip(request), 'unlock', key, '解锁编辑', 'success')
        await ws_mgr.broadcast({'type': 'edit_lock', 'key': key, 'by': username})
    return {'ok': True}

# ---------------- API：评论 / 日志 ----------------
def _visible_member_accounts(viewer: str):
    """成员级可见性（2026-11-12）：viewer 视角下「可见」的成员账号集合。

    口径（评论 @ 权限过滤方案）：
      ① 看板关系人：viewer 可见看板（user_allowed，管理员豁免=全部看板）中，
         任一看板的负责人 / 参与人 —— 这些名单在界面上对 viewer 直接可见；
      ② 部门同事：与 viewer 在 team_members.departments 有共同部门的成员
         （#165 部门单一来源口径）。
    管理员（is_admin）→ None = 不限（管理员权限独立于架构外，与 user_allowed 同规）。
    """
    if is_admin(viewer):
        return None
    boards, _cols = user_allowed(viewer)
    accs = set()
    if boards is None:
        rows = dbq('SELECT owner, participants FROM boards')
    elif boards:
        marks = ','.join('?' * len(boards))
        rows = dbq(f'SELECT owner, participants FROM boards WHERE board_id IN ({marks})',
                   tuple(boards))
    else:
        rows = []
    for r in rows:
        for a in (((r['owner'] or '') + ',' + (r['participants'] or '')).split(',')):
            a = a.strip()
            if a:
                accs.add(a)
    # ② 部门同事
    mine = dbq('SELECT departments FROM team_members WHERE account=? LIMIT 1', (viewer,))
    my_depts = {x.strip() for x in ((mine[0]['departments'] if mine else '') or '').split(',')
                if x.strip()}
    if my_depts:
        for r in dbq('SELECT account, departments FROM team_members'):
            depts = {x.strip() for x in (r['departments'] or '').split(',') if x.strip()}
            if depts & my_depts and (r['account'] or '').strip():
                accs.add(r['account'].strip())
    return accs


def _mention_pool_names_for_board(bid: str, username: str):
    """评论 @ 候选池（双重口径，2026-11-12 修订；2026-11-13 抽出按看板复用 ——
    板块评论与事项评论共用同一候选池口径）：

      ① 目标对该**看板**有架构内可见路径（user_allowed(arch_only=True)，
         2026-11-06 #77 口径不变）—— 被 @ 的人得能打开该看板，提及消息才有意义；
         ⚠️ 管理员的**超管可见性不计入**（用户 2026-11-06 确认：管理员权限独立于
         架构外，不能因为是管理员就谁都能 @ 到）——管理员只有同时具备架构内身份
         （看板负责人/参与人/架构负责人/组员）才出现在候选池；
      ② 目标**对当前用户可见**（_visible_member_accounts：看板关系人 ∪ 部门同事，
         管理员豁免）—— 组织权限上与当前用户没有可见交集的人不能被 @，
         搜索与 @ 列表同样不展示。
    没有登录账号的成员无法登录也收不到提及消息（_mention_receiver 投递语义）→ 天然排除。
    """
    vis = _visible_member_accounts(username)
    names = set()
    for u in dbq('SELECT username FROM users'):
        acct = u['username']
        boards, _cols = user_allowed(acct, arch_only=True)
        if boards is not None and bid not in boards:
            continue
        if vis is not None and acct not in vis:
            continue
        for m in dbq('SELECT name FROM team_members WHERE account=?', (acct,)):
            if (m['name'] or '').strip():
                names.add(m['name'].strip())
    return names


def _mention_pool_names(card_id: str, username: str):
    """事项评论 @ 候选池 = 该卡片所属看板的候选池（_mention_pool_names_for_board）。"""
    row = dbq('SELECT board_id FROM cards WHERE card_id=? AND deleted=0', (card_id,))
    if not row:
        raise HTTPException(404, '事项不存在')
    return _mention_pool_names_for_board(row[0]['board_id'], username)


@app.get('/api/cards/{card_id}/mention_pool')
def mention_pool(card_id: str, username: str = Depends(require_auth)):
    """评论 @ 候选池：对该看板有可见路径 **且** 对当前用户可见的成员姓名。"""
    check_card_access(card_id, username)
    return {'names': sorted(_mention_pool_names(card_id, username))}

@app.get('/api/cards/{card_id}/comments')
def get_comments(card_id: str, username: str = Depends(require_auth)):
    # 可见性校验：该卡片所属看板对当前账号不可见 → 403（此前只做登录校验，
    # 不可见看板的评论可被直接调 API 读取 → 越权读）
    check_card_access(card_id, username)
    rows = dbq('SELECT id, card_id, username, content, mentions, created_at FROM comments WHERE card_id=? ORDER BY id DESC', (card_id,))
    return {'comments': [dict(r) for r in rows]}

@app.post('/api/cards/{card_id}/comments')
async def add_comment(card_id: str, req: CommentReq, username: str = Depends(require_auth), request: Request = None):
    check_card_access(card_id, username)
    # T-267i102：字数限制（前后端同源）
    text_check_field('card_comment', req.content)
    if not req.content or not req.content.strip():
        raise HTTPException(400, '评论不能为空')
    # @ 提及：mentions 是被提及的成员姓名列表（与 owner 字段同口径）
    mentions = [m.strip() for m in (req.mentions or []) if m and m.strip()]
    # 去重且保序
    seen = set(); ms = []
    for m in mentions:
        if m not in seen:
            seen.add(m); ms.append(m)
    # @ 提及权限校验（2026-11-12）：候选池 = 看板可见 ∩ 对当前用户可见，
    # 池外成员（含对当前用户不可见者）拒绝被 @ —— 防止绕过前端直调 API。
    if ms:
        _pool = _mention_pool_names(card_id, username)
        _bad = [m for m in ms if m not in _pool]
        if _bad:
            raise HTTPException(403, '以下成员对您不可见，无法@：' + '、'.join(_bad))
    dbe('INSERT INTO comments (card_id, username, content, mentions) VALUES (?,?,?,?)',
        (card_id, username, req.content.strip(), ';'.join(ms)))
    log_action(card_id, username, 'comment', req.content.strip()[:200])
    audit_log(username, client_ip(request), 'comment', f'卡片 {card_id}', '发表评论', 'success')
    # 为每个被提及的成员投递一条消息（收件人 = 成员对应的登录账号；没有账号的成员按姓名记录）
    if ms:
        card_name = ''
        crow = dbq('SELECT card_name FROM cards WHERE card_id=? AND deleted=0', (card_id,))
        if crow:
            card_name = crow[0]['card_name'] or ''
        _pop = 1 if _is_senior_sender(username) else 0   # T-267i244：上级的 @ 需弹窗
        for m in ms:
            recv = _mention_receiver(m)
            if not recv or recv == username:
                continue   # 不给自己发消息
            dbe('INSERT INTO messages (receiver, sender, card_id, kind, content, need_popup) VALUES (?,?,?,?,?,?)',
                (recv, username, card_id, 'mention',
                 (req.content.strip()[:200] if req.content.strip() else '提及了你'), _pop))
    await ws_mgr.broadcast({'type': 'comment', 'card_id': card_id,
        'by': username}, exclude=username)
    return {'ok': True}

# ---------------- API：每周进展（T-215 2026-11-24）----------------
class WeekProgressReq(BaseModel):
    """父子事项预览【每周进展】保存：items = {周数原文: 内容}（全量提交，幂等覆盖）"""
    items: dict = {}

@app.get('/api/cards/{card_id}/week-progress')
async def get_week_progress(card_id: str, username: str = Depends(require_auth)):
    check_card_access(card_id, username)
    rows = dbq('SELECT week, content, updated_by, updated_at FROM card_week_progress WHERE card_id=?',
               (card_id,))
    # T-267i360：带上「已归档周」——前端据此锁定输入并加【归档】标识
    _arch = [r['week'] for r in dbq('SELECT week FROM weekly_archive')]
    return {'progress': {r['week']: {'content': r['content'],
                                     'updated_by': r['updated_by'],
                                     'updated_at': r['updated_at']} for r in rows},
            'archived': _arch}

@app.post('/api/cards/{card_id}/week-progress')
async def save_week_progress(card_id: str, req: WeekProgressReq,
                             username: str = Depends(require_writer), request: Request = None):
    check_card_access(card_id, username)
    # T-239（2026-11-26 用户需求）：每周进展保存 = 数据变更 —— 综合追加人员（无原生身份）
    # 仅可查看与评论，禁止修改
    if _syn_write_denied(username, card_id=card_id):
        raise HTTPException(403, '综合看板追加人员仅可查看与评论，如需编辑请联系负责人或管理员')
    # T-221：每周进展**独立编辑锁**护栏（week_progress:<card_id>，与事项编辑锁互不影响）——
    # check→acquire 一次性认领：他人持有 → 409「已被 <姓名> 编辑中」；
    # 本人经弹窗认领（/api/locks/acquire）则 fresh=False，写完不释放（交给弹窗生命周期）；
    # 直调 API 的一次性认领写完即释放。
    _wp_lk = 'week_progress:' + card_id
    _wp_fresh = _lock_oneshot(_wp_lk, username, '每周进展', '保存')
    crow = dbq('SELECT card_name, week_no FROM cards WHERE card_id=? AND deleted=0', (card_id,))
    if not crow:
        raise HTTPException(404, '事项不存在或已删除')
    # 清洗：周数键去空白；内容按【字数限制】配置校验；非法周数键（不在 WEEK_RE 口径）拒绝 ——
    # 防止前端异常把垃圾键写进表
    items = {}
    for k, v in (req.items or {}).items():
        wk = (k or '').strip()
        if not wk:
            continue
        if not WEEK_RE.match(wk):
            raise HTTPException(400, '周数格式不正确：%s' % wk[:20])
        _v = (v or '').strip()
        text_check_field('wk_progress_desc', _v)   # T-267i102：原硬编码截断 2000 → 按配置校验
        items[wk] = _v
    # T-267i360（用户 2026-12-11）：**归档周锁定** —— 该周进展已是历史快照，内容有变化才拒绝
    #   （整表全量提交，未改动的归档周不应被误拦）
    _cur_wp = {r['week']: (r['content'] or '') for r in
               dbq('SELECT week, content FROM card_week_progress WHERE card_id=?', (card_id,))}
    _locked = [wk for wk, c in items.items() if _wk_week_archived(wk) and _cur_wp.get(wk, '') != c]
    if _locked:
        raise HTTPException(409, '该周已归档，每周进展已锁定不可修改：%s' % '、'.join(sorted(_locked)))
    for wk, content in items.items():
        if content:
            dbe('''INSERT INTO card_week_progress (card_id, week, content, updated_by, updated_at)
                   VALUES (?,?,?,?,datetime('now','localtime'))
                   ON CONFLICT(card_id, week) DO UPDATE SET content=excluded.content,
                     updated_by=excluded.updated_by, updated_at=excluded.updated_at''',
                (card_id, wk, content, username))
        else:
            dbe('DELETE FROM card_week_progress WHERE card_id=? AND week=?', (card_id, wk))
    log_action(card_id, username, 'update', '每周进展保存（%d 周）' % len(items))
    audit_log(username, client_ip(request), 'update', f'事项 {crow[0]["card_name"]}',
              '保存每周进展（%d 周）' % len(items), 'success')
    if _wp_fresh:
        _lock_release(_wp_lk, username)
    return {'ok': True}

# ---------------- API：消息中心 ----------------
def _is_senior_sender(account: str) -> bool:
    """发送人是否「总经理 / 中心负责人」（T-267i244：其 @ 提及需登录后弹窗同步，不能只躺在通知里）。"""
    if not account:
        return False
    return bool(dbq("""SELECT 1 AS hit FROM org_appointments a
                       JOIN team_members m ON m.id=a.member_id
                       WHERE m.account=? AND a.role_key IN ('gm','center_head') LIMIT 1""", (account,)))


def _mention_receiver(member_name):
    """把被提及的成员姓名映射到收件人标识。
    优先用该成员绑定的登录账号（team_members.account）；
    没有绑定账号时退回姓名本身（前端匹配当前用户名）。
    返回空串表示无法投递。"""
    name = (member_name or '').strip()
    if not name:
        return ''
    rows = dbq('SELECT account FROM team_members WHERE name=?', (name,))
    if rows and (rows[0]['account'] or '').strip():
        return rows[0]['account'].strip()
    return name

@app.get('/api/messages')
def get_messages(username: str = Depends(require_auth)):
    """当前用户的消息列表 + 未读数。
    收件人匹配：账号本身、以及该账号绑定的成员姓名（两种都收，避免绑定遗漏）。"""
    names = [username]
    rows = dbq('SELECT name FROM team_members WHERE account=?', (username,))
    for r in rows:
        if r['name'] and r['name'] not in names:
            names.append(r['name'])
    marks = ','.join('?' * len(names))
    msgs = dbq(f'''SELECT g.id, g.receiver, g.sender, g.card_id, g.kind, g.content, g.read_at, g.created_at,
                          COALESCE(NULLIF(m.name, ''), CASE WHEN u.role='admin' THEN '管理员' ELSE g.sender END) AS sender_name
                    FROM messages g
                    LEFT JOIN team_members m ON m.account = g.sender
                    LEFT JOIN users u ON u.username = g.sender
                    WHERE g.receiver IN ({marks}) ORDER BY g.id DESC LIMIT 200''', tuple(names))
    unread = dbq(f'SELECT COUNT(*) c FROM messages g WHERE g.receiver IN ({marks}) AND read_at=\'\'', tuple(names))
    out = []
    for r in msgs:
        d = dict(r)
        # T-267i238：跨组协同邀请 → 附带审批信息（当前用户可否同意/拒绝）
        if d.get('kind') == 'board_collab_invite':
            try:
                inv = dbq('SELECT * FROM board_collab_invites WHERE id=?', (int(d.get('card_id') or 0),))
            except Exception:
                inv = []
            if inv:
                i = dict(inv[0])
                side = 'invitee' if i['invitee'] in names else ('leader' if i['leader'] in names else '')
                stt = i['status_invitee'] if side == 'invitee' else (i['status_leader'] if side == 'leader' else '')
                d['invite'] = {'id': i['id'], 'board_id': i['board_id'], 'side': side,
                               'status': stt, 'can_act': bool(side) and stt == 'pending',
                               'invitee_name': _account_member_name(i['invitee'])}
        out.append(d)
    return {'messages': out, 'unread': unread[0]['c'] if unread else 0}


@app.get('/api/messages/popups')
def message_popups(username: str = Depends(require_auth)):
    """登录后需要**弹窗同步**的通知（T-267i244，用户 2026-12-09）。

    三类（不能只躺在消息中心）：
      ① 待我审批的跨组协同邀请 —— 每次登录都弹，直到我处理（不置 popup_at）；
      ② 跨组协同结果（已加入 / 被拒绝）—— need_popup=1 且未弹过，弹一次即置 popup_at；
      ③ 总经理 / 中心负责人的 @ 提及 —— 同上，弹一次。
    """
    names = [username]
    for r in dbq('SELECT name FROM team_members WHERE account=?', (username,)):
        if r['name'] and r['name'] not in names:
            names.append(r['name'])
    marks = ','.join('?' * len(names))
    out = []
    # ① 待我审批的协同邀请
    invs = dbq(f'''SELECT i.*, IFNULL(b.board_name, i.board_id) AS board_name
                   FROM board_collab_invites i LEFT JOIN boards b ON b.board_id=i.board_id
                   WHERE (i.invitee IN ({marks}) AND i.status_invitee='pending')
                      OR (i.leader IN ({marks}) AND i.status_leader='pending')
                   ORDER BY i.id DESC LIMIT 20''', tuple(names) + tuple(names))
    seen = set()
    for r in invs:
        i = dict(r)
        if i['id'] in seen:
            continue
        seen.add(i['id'])
        side = 'invitee' if i['invitee'] in names else 'leader'
        inviter = _account_member_name(i['inviter'])
        invitee = _account_member_name(i['invitee'])
        text = (f'{inviter} 邀请你参与看板「{i["board_name"]}」的跨组协同，需你同意'
                if side == 'invitee' else
                f'{inviter} 邀请你的组员 {invitee} 参与看板「{i["board_name"]}」的跨组协同，需你同意')
        out.append({'type': 'invite', 'invite_id': i['id'], 'board_id': i['board_id'],
                    'board_name': i['board_name'], 'side': side, 'inviter': inviter,
                    'invitee': invitee, 'text': text})
    # ②③ 一次性弹窗消息
    msgs = dbq(f'''SELECT g.id, g.kind, g.card_id, g.content,
                          COALESCE(NULLIF(m.name, ''), CASE WHEN u.role='admin' THEN '管理员' ELSE g.sender END) AS sender_name,
                          IFNULL(c.card_name, '') AS card_name
                   FROM messages g
                   LEFT JOIN team_members m ON m.account=g.sender
                   LEFT JOIN users u ON u.username=g.sender
                   LEFT JOIN cards c ON c.card_id=g.card_id
                   WHERE g.receiver IN ({marks}) AND g.need_popup=1 AND IFNULL(g.popup_at,'')=''
                   ORDER BY g.id DESC LIMIT 10''', tuple(names))
    for r in msgs:
        d = dict(r)
        if d['kind'] == 'board_collab_invite':
            out.append({'type': 'invite_result', 'message_id': d['id'],
                        'ok': ('已双方同意' in (d['content'] or '')),
                        'text': d['content'] or '', 'sender_name': d['sender_name']})
        elif (d['kind'] or '').startswith('weekly_') or d['kind'] == 'card_week_remind':
            # T-267i269（用户 2026-12-09）：周报相关交互（催促 / 打回 / 反审核）也要即时弹窗
            out.append({'type': 'weekly', 'message_id': d['id'], 'kind': d['kind'],
                        'sender_name': d['sender_name'], 'text': d['content'] or '',
                        'week': d['card_id'] or ''})
        else:
            out.append({'type': 'mention', 'message_id': d['id'], 'sender_name': d['sender_name'],
                        'text': d['content'] or '', 'card_id': d['card_id'] or '',
                        'card_name': d['card_name'] or ''})
    return {'popups': out}


@app.post('/api/messages/{mid}/popup-ack')
def message_popup_ack(mid: int, username: str = Depends(require_auth)):
    """标记消息已弹过窗（T-267i244：一次性弹窗，避免每次登录重复打扰）。"""
    names = [username]
    for r in dbq('SELECT name FROM team_members WHERE account=?', (username,)):
        if r['name'] and r['name'] not in names:
            names.append(r['name'])
    marks = ','.join('?' * len(names))
    dbe(f"""UPDATE messages SET popup_at=datetime('now','localtime')
            WHERE id=? AND receiver IN ({marks}) AND IFNULL(popup_at,'')=''""",
        (mid,) + tuple(names))
    return {'ok': True}

@app.post('/api/messages/{mid}/read')
def read_message(mid: int, username: str = Depends(require_auth)):
    names = [username]
    rows = dbq('SELECT name FROM team_members WHERE account=?', (username,))
    for r in rows:
        if r['name'] and r['name'] not in names:
            names.append(r['name'])
    marks = ','.join('?' * len(names))
    cur = dbq(f'SELECT id, read_at FROM messages WHERE id=? AND receiver IN ({marks})', (mid,) + tuple(names))
    if not cur:
        raise HTTPException(404, '消息不存在或不属于当前用户')
    if not cur[0]['read_at']:
        dbe("UPDATE messages SET read_at=datetime('now','localtime') WHERE id=?", (mid,))
    return {'ok': True}

@app.post('/api/messages/read-all')
def read_all_messages(username: str = Depends(require_auth)):
    """一键标记当前用户的全部消息为已读。"""
    names = [username]
    rows = dbq('SELECT name FROM team_members WHERE account=?', (username,))
    for r in rows:
        if r['name'] and r['name'] not in names:
            names.append(r['name'])
    marks = ','.join('?' * len(names))
    dbe(f"UPDATE messages SET read_at=datetime('now','localtime') WHERE receiver IN ({marks}) AND read_at=''",
        tuple(names))
    return {'ok': True}

@app.post('/api/messages/clear-all')
def clear_all_messages(username: str = Depends(require_auth), request: Request = None):
    """T-240（2026-11-26 用户需求）：清空当前用户的**全部消息**（一键清除，前端二次确认）。

    范围与 GET /api/messages 完全一致（receiver = 账号 ∪ 绑定成员姓名）——
    只删自己的消息，不影响其他用户。物理删除（清空语义，非软删）。"""
    names = [username]
    rows = dbq('SELECT name FROM team_members WHERE account=?', (username,))
    for r in rows:
        if r['name'] and r['name'] not in names:
            names.append(r['name'])
    marks = ','.join('?' * len(names))
    cur = dbe(f"DELETE FROM messages WHERE receiver IN ({marks})", tuple(names))
    audit_log(username, client_ip(request), 'message_clear', '消息中心',
              '清空全部消息（%d 条）' % (cur.rowcount or 0), 'success')
    return {'ok': True, 'cleared': cur.rowcount or 0}

@app.get('/api/cards/{card_id}/actions')
def get_actions(card_id: str, username: str = Depends(require_auth)):
    check_card_access(card_id, username)
    rows = dbq('SELECT username, action, detail, created_at FROM actions WHERE card_id=? ORDER BY id DESC LIMIT 30',
               (card_id,))
    return {'actions': [dict(r) for r in rows]}

# ---------------- API：子事项 ----------------
class SubtaskReq(BaseModel):
    title: Optional[str] = None
    done: Optional[int] = None
    sort: Optional[int] = None
    parent_id: Optional[int] = None   # 上级子事项 id（0/None = 顶层）


def build_subtask_tree(rows):
    """把平铺的子事项列表组装成树（children 嵌套）。

    孤儿节点（parent_id 指向不存在的行）会被提到顶层，避免子事项「消失」。
    """
    items = []
    index = {}
    for r in rows:
        d = dict(r)
        d['children'] = []
        items.append(d)
        index[d['id']] = d
    roots = []
    for d in items:
        pid = d.get('parent_id') or 0
        if pid and pid in index and pid != d['id']:
            index[pid]['children'].append(d)
        else:
            roots.append(d)
    # 防御环路：若因数据异常形成环，按原顺序提为顶层
    def depth_of(d, seen=None):
        seen = seen or set()
        n = 0
        cur = d
        while cur.get('children'):
            cur = cur['children'][0]
            if cur['id'] in seen:
                break
            seen.add(cur['id'])
            n += 1
            if n > 32:
                break
        return n
    for d in items:
        d['depth'] = depth_of(d)
    return roots, items


@app.get('/api/cards/{card_id}/subtasks')
def get_subtasks(card_id: str, username: str = Depends(require_auth)):
    """返回子事项**树形**结构：顶层子事项在 subtasks，每项带 children 子树"""
    check_card_access(card_id, username)
    rows = dbq('SELECT id, card_id, title, done, sort, done_by, done_at, created_by, parent_id, created_at '
               'FROM card_subtasks WHERE card_id=? ORDER BY sort, id', (card_id,))
    roots, flat = build_subtask_tree(rows)
    return {'subtasks': roots, 'flat': flat,
            'total': len(flat), 'done': sum(1 for x in flat if x.get('done'))}

@app.get('/api/cards/{card_id}/children')
def get_card_children(card_id: str, username: str = Depends(require_auth)):
    """返回该事项的**子事项树**（子卡片递归嵌套），供列表与弹窗按目录展示"""
    check_card_access(card_id, username)
    boards, columns = user_allowed(username)
    all_rows = [dict(r) for r in dbq('SELECT * FROM cards WHERE deleted=0')]
    mine = filter_rows(all_rows, boards, columns)
    by_parent = defaultdict(list)
    for r in mine:
        if r.get('parent_id'):
            by_parent[r['parent_id']].append(r)

    def build(pid, depth=0):
        out = []
        # 子事项排序与主事项列表保持一致：置顶优先，其余按创建时间降序（新的在前）
        for r in sorted(by_parent.get(pid, []),
                        key=lambda x: (0 if x.get('pinned') else 1,
                                       -_ts(x.get('created')), x['card_id'])):
            d = dict(r)
            d['children'] = build(r['card_id'], depth + 1) if depth < 6 else []
            d['child_count'] = len(by_parent.get(r['card_id'], []))
            d['locked_by'] = lock_mgr.who(r['card_id'])
            d['locked_by_name'] = lock_mgr.who_name(r['card_id'])   # 显示用姓名（空回退账号）
            out.append(d)
        return out

    tree = build(card_id)
    stack = list(tree)
    total = 0
    ids = []
    while stack:
        n = stack.pop()
        total += 1
        ids.append(n['card_id'])
        stack.extend(n.get('children') or [])
    # 子事项待办统计（2026-11-09 #94）：与主事项列表同款口径 → 目录子行显示【待办：n/N】
    st = subtask_stats(ids) if ids else {}
    stack = list(tree)
    while stack:
        n = stack.pop()
        n['subtask_done'] = st.get(n['card_id'], {}).get('done', 0)
        n['subtask_total'] = st.get(n['card_id'], {}).get('total', 0)
        stack.extend(n.get('children') or [])
    return {'children': tree, 'total': total}


@app.post('/api/cards/{card_id}/subtasks')
async def add_subtask(card_id: str, req: SubtaskReq, username: str = Depends(require_writer), request: Request = None):
    # T-239：综合追加人员（无原生身份）仅可查看与评论 —— 数据变更护栏
    if _syn_write_denied(username, card_id=card_id):
        raise HTTPException(403, '综合看板追加人员仅可查看与评论，如需编辑请联系负责人或管理员')
    # 编辑锁（2026-11-12 check→acquire）：父事项被他人编辑中 → 409；新认领写完即释放
    _fresh = _lock_oneshot(card_id, username, '卡片', '新增子事项')
    title = (req.title or '').strip()
    # T-267i102：字数限制（前后端同源）
    text_check_field('subtask_title', title)
    if not title:
        raise HTTPException(400, '子事项标题不能为空')
    card_row = dbq('SELECT board_id FROM cards WHERE card_id=? AND deleted=0', (card_id,))
    if not card_row:
        raise HTTPException(404, '卡片不存在或已删除')
    # 2026-11-10 #130：待办任务只能由**该事项的负责人**发起/创建 ——
    #   参与人、普通可见用户均无权（负责人及以上层级 / 管理员按既有继承语义放行）。
    if PERM_ENABLED and not (is_admin(username) or username == SUPER_ADMIN
                             or has_role(dbq, username, perm_chain(card_id=card_id), LV_CARD_OWNER)):
        raise HTTPException(403, '仅事项负责人可发起该事项的待办任务，如需新增请联系负责人或管理员')
    check_board_access(card_row[0]['board_id'], username)
    if not dbq('SELECT 1 FROM cards WHERE card_id=? AND deleted=0', (card_id,)):
        raise HTTPException(404, '卡片不存在或已删除')
    mx = dbq('SELECT COALESCE(MAX(sort),0) m FROM card_subtasks WHERE card_id=?', (card_id,))[0]['m']
    # 层级：parent_id 必须是同一卡片下的既有子事项（0/None = 顶层）
    pid = int(req.parent_id or 0)
    if pid:
        if not dbq('SELECT 1 FROM card_subtasks WHERE id=? AND card_id=?', (pid, card_id)):
            raise HTTPException(400, '上级子事项不存在')
        # 防止成环：父级不能是自己的后代
        anc = dbq('SELECT id, parent_id FROM card_subtasks WHERE card_id=?', (card_id,))
        byid = {r['id']: (r['parent_id'] or 0) for r in anc}
        cur, guard = pid, 0
        while cur and guard < 64:
            cur = byid.get(cur, 0)
            guard += 1
            if cur == pid:
                raise HTTPException(400, '不能把子事项挂到它自己的下级')
    dbe('INSERT INTO card_subtasks (card_id, title, done, sort, created_by, parent_id) VALUES (?,?,?,?,?,?)',
        (card_id, title, 0, mx + 10, username, pid))
    log_action(card_id, username, 'subtask_add', title)
    audit_log(username, client_ip(request), 'subtask_add', f'卡片 {card_id}',
              ('新增子事项：%s' % title) + (f'（上级 #{pid}）' if pid else ''), 'success')
    await ws_mgr.broadcast({'type': 'card_update', 'card_id': card_id,
        'by': username}, exclude=username)
    if _fresh:
        _lock_release(card_id, username)
    return {'ok': True}

@app.put('/api/cards/{card_id}/subtasks/{sid}')
async def update_subtask(card_id: str, sid: int, req: SubtaskReq,
                         username: str = Depends(require_writer), request: Request = None):
    # T-239：综合追加人员（无原生身份）仅可查看与评论 —— 数据变更护栏
    if _syn_write_denied(username, card_id=card_id):
        raise HTTPException(403, '综合看板追加人员仅可查看与评论，如需编辑请联系负责人或管理员')
    # 编辑锁（2026-11-12 check→acquire）：父事项被他人编辑中 → 409；新认领写完即释放
    _fresh = _lock_oneshot(card_id, username, '卡片', '修改子事项')
    _cr = dbq('SELECT board_id FROM cards WHERE card_id=? AND deleted=0', (card_id,))
    if _cr:
        check_board_access(_cr[0]['board_id'], username)
    row = dbq('SELECT 1 FROM card_subtasks WHERE id=? AND card_id=?', (sid, card_id))
    if not row:
        raise HTTPException(404, '子事项不存在')
    sets, vals = [], []
    if req.title is not None:
        t = req.title.strip()
        if not t:
            raise HTTPException(400, '子事项标题不能为空')
        sets.append('title=?'); vals.append(t)
    if req.done is not None:
        sets.append('done=?'); vals.append(1 if req.done else 0)
        sets.append('done_by=?'); vals.append(username if req.done else '')
        sets.append('done_at=?'); vals.append(time.strftime('%Y-%m-%d %H:%M:%S') if req.done else '')
    if req.sort is not None:
        sets.append('sort=?'); vals.append(req.sort)
    if not sets:
        raise HTTPException(400, '没有可更新的字段')
    vals.append(sid)
    dbe(f'UPDATE card_subtasks SET {", ".join(sets)} WHERE id=?', vals)
    log_action(card_id, username, 'subtask_update', f'#{sid} done={req.done}')
    audit_log(username, client_ip(request), 'subtask_update', f'卡片 {card_id} 子事项#{sid}', '更新子事项（勾选/改名/排序）', 'success')
    await ws_mgr.broadcast({'type': 'card_update', 'card_id': card_id,
        'by': username}, exclude=username)
    if _fresh:
        _lock_release(card_id, username)
    return {'ok': True}

@app.delete('/api/cards/{card_id}/subtasks/{sid}')
async def delete_subtask(card_id: str, sid: int, username: str = Depends(require_writer), request: Request = None):
    # T-239：综合追加人员（无原生身份）仅可查看与评论 —— 数据变更护栏
    if _syn_write_denied(username, card_id=card_id):
        raise HTTPException(403, '综合看板追加人员仅可查看与评论，如需编辑请联系负责人或管理员')
    # 编辑锁（2026-11-12 check→acquire）：父事项被他人编辑中 → 409；新认领写完即释放
    _fresh = _lock_oneshot(card_id, username, '卡片', '删除子事项')
    _cr2 = dbq('SELECT board_id FROM cards WHERE card_id=? AND deleted=0', (card_id,))
    if _cr2:
        check_board_access(_cr2[0]['board_id'], username)
    # 删除父级时一并删除其所有后代，避免留下孤儿节点
    allrows = dbq('SELECT id, parent_id FROM card_subtasks WHERE card_id=?', (card_id,))
    byid = {r['id']: (r['parent_id'] or 0) for r in allrows}
    victims = {sid}
    changed = True
    while changed:
        changed = False
        for cid, pid in byid.items():
            if pid in victims and cid not in victims:
                victims.add(cid)
                changed = True
    marks = ','.join('?' * len(victims))
    res = dbe(f'DELETE FROM card_subtasks WHERE card_id=? AND id IN ({marks})',
              [card_id] + sorted(victims))
    if res.rowcount == 0:
        raise HTTPException(404, '子事项不存在')
    extra = len(victims) - 1
    log_action(card_id, username, 'subtask_del', f'#{sid}' + (f' (+{extra} 下级)' if extra else ''))
    audit_log(username, client_ip(request), 'subtask_delete', f'卡片 {card_id} 子事项#{sid}',
              ('删除子事项：%s' % ('含 %d 个下级' % extra if extra else '单条')), 'success')
    await ws_mgr.broadcast({'type': 'card_update', 'card_id': card_id,
        'by': username}, exclude=username)
    if _fresh:
        _lock_release(card_id, username)
    return {'ok': True}

# ---------------- API：团队管理 ----------------
@app.get('/api/team')
def get_team(username: str = Depends(require_auth)):
    rows = dbq('''SELECT m.id, m.name, m.workgroups, m.account, m.emp_no, m.departments, m.status,
                        u.role AS role, u.allowed_boards AS allowed_boards,
                        (u.password_hash IS NOT NULL AND u.password_hash != '') AS password_set
                 FROM team_members m
                 LEFT JOIN users u ON u.username = m.account
                 ORDER BY m.id''')
    out = [dict(r) for r in rows]
    # T-267i154：小组归属（板块负责人须与看板负责人同组）——
    #   供前端板块负责人选人池做同口径过滤（后端 _column_owner_group_error 仍为硬校验）。
    #   组 id 无敏感性，非管理员也下发。
    _gcache = {}
    for m in out:
        m['group_ids'] = sorted(_member_group_ids(m.get('account') or m.get('name') or '', _gcache))
    # T-267i159：部门长标记（板块负责人候选池排除；后端 _column_owner_dept_error 为硬校验）
    _dh_accs = {r['account'] for r in dbq(
        "SELECT DISTINCT m.account AS account FROM org_appointments a"
        " JOIN team_members m ON m.id=a.member_id"
        " WHERE a.role_key='dept_head' AND IFNULL(m.account,'')<>''")}
    for m in out:
        m['is_dept_head'] = bool((m.get('account') or '') in _dh_accs)
        # T-267i159b：部门长管辖节点（含后代）——前端按「看板归属节点是否落入该范围」过滤
        m['dept_head_scope'] = (sorted(_dept_head_scope_nodes(m.get('account') or ''))
                                if m['is_dept_head'] else [])
    # 组织归属来源（架构管理优先）——供前端标注「以架构管理为准 / 与架构管理冲突」
    appt_nodes = defaultdict(set)
    for r in dbq('SELECT a.member_id, n.name FROM org_appointments a '
                 'JOIN org_nodes n ON n.id=a.node_id'):
        appt_nodes[r['member_id']].add(r['name'])
    for m in out:
        names = set(x.strip() for x in (m.get('workgroups') or '').split(';') if x.strip())
        # #165 部门：逗号串 → 数组（与个人界面同一字段，双向同步一致）
        m['departments'] = [x.strip() for x in (m.get('departments') or '').split(',') if x.strip()]
        org_names = appt_nodes.get(m['id'], set())
        if org_names:
            m['org_source'] = 'org'
            # 冲突：workgroups 里有架构管理未覆盖的组
            m['org_conflict'] = sorted(names - org_names)
            m['org_nodes'] = sorted(org_names)
        elif names:
            m['org_source'] = 'legacy'
            m['org_conflict'] = []
            m['org_nodes'] = []
        else:
            m['org_source'] = 'none'
            m['org_conflict'] = []
            m['org_nodes'] = []
    if not is_admin(username):
        # 非管理员：脱敏角色/密码状态（成员管理是管理员页面用不到）。
        # ⚠️ account **不能清**（2026-11-04 用户反馈）——
        #   「姓名 → 账号」映射是选人选人的必需依赖：树选负责人/参与人的
        #   requireAccount 判定与 bcAccountByName 转换都靠它。
        #   清空 → 所有人被判「未开通账号」不可选 + 负责人筛选降级成账号下拉。
        for m in out:
            m['role'] = ''
            m['password_set'] = False
            m.pop('org_conflict', None)
            m.pop('org_nodes', None)
    return {'members': out}

class TeamReq(BaseModel):
    name: str
    # workgroups 已下线：成员的组织归属统一由【架构管理】的任命维护，
    # 成员页面不再提交该字段（后端也不写 team_members.workgroups）。
    account: Optional[str] = None   # 配套登录账号（username），可空=不开通
    password: Optional[str] = None  # 开通账号时的密码
    role: str = 'editor'
    departments: Optional[List[str]] = None   # T-0169 部门（多选）；None=不设置

class TeamUpdateReq(BaseModel):
    name: str
    account: Optional[str] = None   # 变更账号关联：空串=关闭，非空前=开通/绑定
    password: Optional[str] = None
    role: Optional[str] = None
    emp_no: Optional[str] = None    # #154 ID（工号）：仅超级管理员可改；空串=清除（回退成员编号展示）
    departments: Optional[List[str]] = None   # #165 部门（多选）；None=本次不动该字段
    status: Optional[str] = None    # T-013c 离岗：''=在岗，'departed'=离岗；None=本次不动该字段

def _norm_workgroups(workgroups):
    """（兼容保留）工作组名归一化。
    成员页面已下线工作组选择入口，workgroups 只由【架构管理】同步写入，
    此函数暂留供旧数据清理/迁移脚本使用。"""
    if not workgroups: return ''
    seen=[]; seen_set=set()
    for g in workgroups:
        g=str(g).strip()
        if g and g not in seen_set:
            seen.append(g); seen_set.add(g)
    return ';'.join(seen)

def _open_account(mid: int, acc_name: str, pwd: Optional[str] = None, role: Optional[str] = None):
    """为成员 mid 开通/绑定登录账号。账号不存在则创建（需密码）；存在则按需更新 role/密码。
    仅存哈希（登录验证用），不存明文。"""
    acc_name = acc_name.strip()
    if not acc_name:
        return
    if role and role not in ('viewer', 'editor', 'admin'):
        role = None
    if not get_user(acc_name):
        if not pwd:
            raise HTTPException(400, '开通新账号需设置密码')
        r = role or 'editor'
        dbe('INSERT INTO users (username, password_hash, role, allowed_boards, allowed_columns) VALUES (?,?,?,?,?)',
            (acc_name, hash_pw(pwd), r, '*', '*'))
    else:
        sets, vals = [], []
        if role in ('viewer', 'editor', 'admin'):
            sets.append('role=?'); vals.append(role)
        if pwd:
            sets.append('password_hash=?'); vals.append(hash_pw(pwd))
        if sets:
            vals.append(acc_name)
            dbe(f'UPDATE users SET {", ".join(sets)} WHERE username=?', vals)
    dbe('UPDATE team_members SET account=? WHERE id=?', (acc_name, mid))

@app.post('/api/team')
def add_team(req: TeamReq, username: str = Depends(require_admin), request: Request = None):
    name = req.name.strip()
    # T-267i102：字数限制（前后端同源）
    text_check_field('team_name', name)
    text_check_field('team_account', (req.account or '').strip())
    if not name:
        raise HTTPException(400, '成员名不能为空')
    if req.account and req.account.strip() == SUPER_ADMIN:
        raise HTTPException(403, f'「{SUPER_ADMIN}」是内置超级管理员，不可被成员关联')
    acc = req.account.strip() if req.account and req.account.strip() else ''
    # #142 账号唯一性校验（2026-11-10）必须在**成员插入之前**：
    #   原实现先插行再校验 → 409 返回时新成员行已落库（重复提交产生脏数据）；
    #   原实现对撞号「自动解除原绑定」更是静默抢号，把原成员账号清空。
    #   现在两者都在写库前拒绝，保证重复提交零副作用。
    #   （账号存在于 users 表但未绑定任何成员 → 仍允许绑定，属正常重绑流程）
    if acc:
        other = dbq('SELECT id, name FROM team_members WHERE account=?', (acc,))
        if other:
            # #151 提示带上占用者姓名（用户需求：弹提示要能看出被谁占用）
            raise HTTPException(409, '账号已存在，不允许重复添加（已被成员「%s」使用）' % other[0]['name'])
    try:
        # workgroups 不再由本接口写入 —— 归属统一由【架构管理】的任命同步维护
        # 成员编号（2026-11-09 #106）：显式取 MAX(id)+1，与存量成员格式一致（小号连续）。
        #   ⚠️ 不用裸 AUTOINCREMENT：sqlite_sequence 是历史高水位（已删成员的旧号
        #   不回落），新成员会拿到 3590 这类大号，与存量 1..41 断层（用户反馈）。
        #   显式插入 rowid 会自动把 seq 顶到 max(id)，旧水位随之自愈。
        _nid = dbq('SELECT COALESCE(MAX(id),0)+1 AS nid FROM team_members')[0]['nid']
        # T-0169 工号自动生成：【no+5位随机数】（与存量 no23892 等格式一致），
        #   撞号重试（对 emp_no 与「未设工号回退展示的成员编号」双口径查重）
        import random as _random
        for _ in range(50):
            cand = 'no%05d' % _random.randint(0, 99999)
            clash = dbq('SELECT 1 FROM team_members WHERE emp_no=?', (cand,))
            clash2 = dbq("SELECT 1 FROM team_members WHERE IFNULL(emp_no,'')='' AND CAST(id AS TEXT)=?",
                         (cand[2:].lstrip('0') or '0',))
            if not clash and not clash2:
                break
        else:
            cand = ''
        dbe('INSERT INTO team_members (id, name, workgroups, emp_no) VALUES (?,?,?,?)',
            (_nid, name, '', cand))
    except sqlite3.IntegrityError:
        raise HTTPException(409, '成员已存在')
    mid = dbq('SELECT id FROM team_members WHERE name=?', (name,))[0]['id']
    if acc:
        _open_account(mid, acc, req.password, req.role)
    # T-0169 部门（多选）：写单一来源列 + 强映射架构参与人（与 #165 同一套）
    if req.departments is not None:
        _set_member_departments(mid, _clean_dept_list(req.departments))
    # 中心参与人补齐（2026-11-12）：新增成员（即使未带部门）也要进中心节点
    # 参与人名单（恒=全员，只增不减、离岗不补）—— 否则新成员会缺席中心名单，
    # #165 的「中心节点参与人=全员」不变量被打破（实测 tyl 缺失即此因）。
    if acc:
        _ensure_center_participants_all()
    audit_log(username, client_ip(request), 'member_create', f'成员 {name}', f'新增成员（id={mid}' + (f'，开通账号 {req.account.strip()}' if req.account and req.account.strip() else '，未开通账号') + '）', 'success')
    return {'ok': True}

@app.put('/api/team/{mid}')
def update_team(mid: int, req: TeamUpdateReq, username: str = Depends(require_admin), request: Request = None):
    name = req.name.strip()
    # T-267i102：字数限制（前后端同源）
    text_check_field('team_name', name)
    text_check_field('team_account', (req.account or '').strip())
    if not name:
        raise HTTPException(400, '成员名不能为空')
    cur = dbq('SELECT 1 FROM team_members WHERE id=?', (mid,))
    if not cur:
        raise HTTPException(404, '成员不存在')
    # 编辑锁（2026-11-12）：双层 —— 成员名单整表会话锁（team:roster，成员编辑弹窗持有）
    # + 单成员锁（team:<mid>，直调 API 场景）。他人持任一把 → 409。
    _lk_r = 'team:roster'
    _fresh_r = _lock_oneshot(_lk_r, username, '成员名单', '编辑')
    _lk = 'team:' + str(mid)
    _fresh = _lock_oneshot(_lk, username, '成员', '编辑')
    old = dbq('SELECT account FROM team_members WHERE id=?', (mid,))
    old_acc = old[0]['account'] if old else ''
    # 密码重置仅超级管理员；管理员可开通/变更账号（首次开通允许设置密码）
    if username != SUPER_ADMIN and req.password:
        raise HTTPException(403, '仅超级管理员可重置密码')
    # 超级管理员关联的成员行：完全只读
    if old_acc == SUPER_ADMIN:
        raise HTTPException(403, f'「{SUPER_ADMIN}」是内置超级管理员，对应成员行不可修改')
    if req.account and req.account.strip() == SUPER_ADMIN:
        raise HTTPException(403, f'不可将成员账号绑定到内置超级管理员「{SUPER_ADMIN}」')
    dup = dbq('SELECT 1 FROM team_members WHERE name=? AND id!=?', (name, mid))
    if dup:
        raise HTTPException(409, f'成员「{name}」已存在')
    # #154 ID（工号）修改：仅超级管理员；全局唯一（与其他成员的 emp_no、
    #   或其未设工号时回退展示的成员编号撞号都拒绝 —— 保证展示层 ID 不重复）
    emp_changed = False
    if req.emp_no is not None:
        if username != SUPER_ADMIN:
            raise HTTPException(403, '仅超级管理员可修改成员 ID（工号）')
        emp = (req.emp_no or '').strip()[:20]
        old_emp = dbq('SELECT emp_no FROM team_members WHERE id=?', (mid,))
        old_emp = (old_emp[0]['emp_no'] or '') if old_emp else ''
        if emp != old_emp:
            # 空值=未设置（回退成员编号展示），不占用、不参与查重；非空才全局唯一
            if emp:
                others = dbq('SELECT id, name, emp_no FROM team_members WHERE id!=?', (mid,))
                clash = next((o for o in others
                              if (o['emp_no'] or '') == emp
                              or ((o['emp_no'] or '') == '' and str(o['id']) == emp)), None)
                if clash:
                    raise HTTPException(409, 'ID已存在，不允许重复修改（已被成员「%s」使用）' % clash['name'])
            dbe('UPDATE team_members SET emp_no=? WHERE id=?', (emp, mid))
            emp_changed = True
    # 只改姓名；workgroups 归【架构管理】独占维护，本接口不触碰
    dbe('UPDATE team_members SET name=? WHERE id=?', (name, mid))
    # 只改角色：成员已有账号且本次未变更账号关联
    # T-013e：'departed'（离岗）成为与 viewer/editor/admin 并列的角色值
    if req.account is None and req.role and old_acc:
        if req.role not in ('viewer', 'editor', 'admin', 'departed'):
            raise HTTPException(400, '角色必须是 viewer/editor/admin/departed')
        if old_acc == SUPER_ADMIN:
            raise HTTPException(403, f'「{SUPER_ADMIN}」是内置超级管理员，角色不可修改')
        dbe('UPDATE users SET role=? WHERE username=?', (req.role, old_acc))
    # 账号关联变更
    if req.account is not None:
        acc = req.account.strip()
        if not acc:
            if old_acc:
                dbe('DELETE FROM users WHERE username=?', (old_acc,))
            dbe('UPDATE team_members SET account="" WHERE id=?', (mid,))
        else:
            # #142 账号唯一性校验（2026-11-10）：换绑目标已被其他成员绑定 → 拒绝，
            #   原为静默抢号（解除原成员绑定），现明确报错且不触碰任何已有数据
            if acc != old_acc:
                other = dbq('SELECT id, name FROM team_members WHERE account=? AND id!=?', (acc, mid))
                if other:
                    raise HTTPException(409, '账号已存在，不允许重复添加（已被成员「%s」使用）' % other[0]['name'])
            _open_account(mid, acc, req.password, req.role)
    # #165 账号换绑：旧账号从部门级参与人移除（新账号由下方部门同步按需加入）
    if req.account is not None and req.account.strip() != old_acc and old_acc:
        for n in _top2_dept_nodes():
            row = dbq('SELECT participants FROM org_nodes WHERE id=?', (n['id'],))
            if not row:
                continue
            cur = [x.strip() for x in (row[0]['participants'] or '').split(',') if x.strip()]
            if old_acc in cur:
                cur = [x for x in cur if x != old_acc]
                dbe('UPDATE org_nodes SET participants=? WHERE id=?', (','.join(cur), n['id']))
    # #165 部门（管理员/超级管理员可改）：写单一来源列 + 强映射架构参与人。
    #   放在账号关联变更**之后**执行 —— 参与人同步用的是成员的最新账号；
    #   账号换绑过（departments 未提交）也要重映射一次，让新账号补进既有部门。
    dept_changed = False
    if req.departments is not None:
        _set_member_departments(mid, _clean_dept_list(req.departments))
        dept_changed = True
    elif req.account is not None and req.account.strip() != old_acc:
        _sync_dept_participants_for_member(mid)
    # T-013e：role='departed' 时账号角色同步 —— UI「保存全部」恒带 account 字段，
    #   上面「只改角色」分支（req.account is None）会被跳过，这里统一兜底。
    if req.role == 'departed' and old_acc and old_acc != SUPER_ADMIN:
        dbe("UPDATE users SET role='departed' WHERE username=?", (old_acc,))
    # T-013c/T-013e 离岗：role='departed'（离岗角色）与 status 字段双向桥接 ——
    #   角色切到离岗 → 成员置离岗 + 从任命/负责人/参与人名单剔除（历史数据不动）；
    #   切回常规角色/无权限 → 恢复在岗（名单不自动回填，需重新任命）。
    #   账号换绑与部门同步先行，剔除用的是成员最新账号。
    status_changed = False
    desired_status = None
    if req.status is not None:
        st = (req.status or '').strip()
        if st not in ('', 'departed'):
            raise HTTPException(400, '状态必须是 在岗 / 离岗')
        desired_status = st
    elif req.role is not None:
        desired_status = 'departed' if req.role == 'departed' else ''
    if desired_status is not None:
        old_st = dbq('SELECT status FROM team_members WHERE id=?', (mid,))
        old_st = (old_st[0]['status'] or '') if old_st else ''
        if desired_status != old_st:
            dbe('UPDATE team_members SET status=? WHERE id=?', (desired_status, mid))
            status_changed = True
            if desired_status == 'departed':
                _strip_member_rosters(mid, action='离岗')
            elif old_st == 'departed' and desired_status == '':
                # 恢复在岗：账号角色若停留 departed → 复位为 viewer（最低在岗权限），
                # 否则登录会被角色口径继续拦截
                acc_row = dbq('SELECT account FROM team_members WHERE id=?', (mid,))
                acc = (acc_row[0]['account'] or '').strip() if acc_row else ''
                if acc:
                    urow = dbq('SELECT role FROM users WHERE username=?', (acc,))
                    if urow and urow[0]['role'] == 'departed':
                        dbe("UPDATE users SET role='viewer' WHERE username=?", (acc,))
    changes = []
    if name != req.name.strip() or True:
        changes = ['姓名/工作组']
    if req.role and old_acc:
        changes.append(f'角色→{req.role}')
    if req.password:
        changes.append('重置密码')
    if req.account is not None and req.account != old_acc:
        changes.append('变更账号关联')
    if emp_changed:
        changes.append(f'ID→{req.emp_no.strip()}')
    if dept_changed:
        changes.append('部门→' + '、'.join(req.departments or []))
    if status_changed:
        changes.append('状态→' + ('离岗' if req.status == 'departed' else '在岗'))
    audit_log(username, client_ip(request), 'member_update', f'成员 {name} (id={mid})', '，'.join(changes) or '资料更新', 'success')
    if _fresh:
        _lock_release(_lk, username)
    if _fresh_r:
        _lock_release(_lk_r, username)
    return {'ok': True}

@app.delete('/api/team/{mid}')
def del_team(mid: int, username: str = Depends(require_admin), request: Request = None):
    cur = dbq('SELECT account, name FROM team_members WHERE id=?', (mid,))
    if not cur:
        raise HTTPException(404, '成员不存在')
    acc, mname = cur[0]['account'], cur[0]['name']
    # 编辑锁（2026-11-12 补缺）：名单整表锁 + 单成员锁双层（同 update_team）
    _lk_r = 'team:roster'
    _fresh_r = _lock_oneshot(_lk_r, username, '成员名单', '删除成员')
    _lk = 'team:' + str(mid)
    _fresh = _lock_oneshot(_lk, username, '成员', '删除')
    if acc == SUPER_ADMIN:
        raise HTTPException(403, f'「{SUPER_ADMIN}」是内置超级管理员，不可删除')
    if acc == username:
        raise HTTPException(400, '不能删除当前登录账号关联的成员')
    if acc:
        dbe('DELETE FROM users WHERE username=?', (acc,))
    # T-013c：删除成员 = 从现有名单（任命/负责人/参与人）中剔除 —— 与离岗共用
    #   同一套剔除逻辑（org_appointments 未开外键级联，必须显式清理）。
    #   历史数据（事项的 owner/参与记录等）一律不动。
    _strip_member_rosters(mid, action='删除')
    dbe('DELETE FROM team_members WHERE id=?', (mid,))
    audit_log(username, client_ip(request), 'member_delete', f'成员 {mname} (id={mid})', f'删除成员' + (f'及关联账号 {acc}' if acc else '') + '，并从任命/负责人/参与人名单剔除', 'success')
    if _fresh:
        _lock_release(_lk, username)
    if _fresh_r:
        _lock_release(_lk_r, username)
    return {'ok': True}

# ---------------- API：工作组管理（工作组树形架构） ----------------
def _wg_rows():
    rows = [dict(r) for r in dbq('SELECT id, name, parent_id, leader, function, boards FROM workgroups ORDER BY id')]
    # 最顶层（财务中心）：板块强制锁定为全部看板
    # T-267i155：封存看板不再出现在挂靠关系里（显示 / 编辑保存均按新口径落库）
    _arch = _archived_board_ids()
    for r in rows:
        if r['parent_id'] == 0:
            r['boards'] = '*'
        elif r['boards']:
            r['boards'] = ','.join(x for x in (r['boards'] or '').split(',')
                                   if x and x not in _arch)
    return rows

def _wg_tree(rows):
    """平铺 rows → 树（children 递归）"""
    by_parent = defaultdict(list)
    for r in rows:
        by_parent[r['parent_id']].append(r)
    def build(pid):
        nodes = []
        for r in by_parent.get(pid, []):
            node = dict(r)
            node['children'] = build(r['id'])
            nodes.append(node)
        return nodes
    return build(0)

def _all_boards():
    """看板来源 = boards 表 ∪ cards 派生的看板（兼容历史仅有卡片、未登记元数据的看板）

    ⚠️ 排序（2026-11-09 #95）：boards 表按 **sort, board_id**（看板管理手工排序），
    cards 派生的未登记看板排在其后（按 board_id）。
    此前最终 sorted 又按 board_id 重排 → sort 完全失效，本版修正。"""
    pairs = {}          # board_id -> dict，保插入序（boards 先按 sort 序插入）
    seen = []
    # T-267i208（用户 2026-12-07）：附带**看板负责人**（账号 + 姓名）——
    #   架构管理「看板绑定」要在每个看板名后标注负责人，前端不必再反查。
    for r in dbq('SELECT b.board_id, b.board_name, b.creator, b.archived_at, b.archived_by,'
                 " IFNULL(b.owner,'') AS owner, IFNULL(m.name,'') AS owner_name"
                 ' FROM boards b LEFT JOIN team_members m ON m.account=b.owner'
                 ' ORDER BY b.sort, b.board_id'):
        d = dict(r)
        pairs[d['board_id']] = {'board_id': d['board_id'], 'board_name': d['board_name'],
                                'creator': d.get('creator') or '',
                                'archived_at': d.get('archived_at') or '', 'archived_by': d.get('archived_by') or '',
                                'owner': d.get('owner') or '', 'owner_name': d.get('owner_name') or ''}
        seen.append(d['board_id'])
    derived = []
    for r in dbq('SELECT DISTINCT board_id, board_name FROM cards WHERE deleted=0'):
        if r['board_id'] not in pairs:
            derived.append({'board_id': r['board_id'], 'board_name': r['board_name'],
                            'creator': '', 'archived_at': '', 'archived_by': '',
                            'owner': '', 'owner_name': ''})
    derived.sort(key=lambda x: x['board_id'])
    return [pairs[b] for b in seen] + derived

# ---------------- 用户个人看板排序（2026-11-09 #101） ----------------
# 需求：排序为**个人层面**的设置，不影响其他用户；
#   默认按超级管理员的布局（boards.sort）展示；用户自行拖拽后，把该用户的
#   布局固化到 user_board_sorts，后续以个人布局为准。
#   超级管理员的拖拽 = 更新全局默认布局（boards.sort）。

def _personal_board_order(username):
    """该用户固化的个人看板顺序（board_id 列表，按 pos 升序）。"""
    return [r['board_id'] for r in
            dbq('SELECT board_id FROM user_board_sorts WHERE username=? ORDER BY pos, board_id',
                (username,))]


def _apply_board_order(boards, username):
    """按用户的个人布局重排 boards 列表（原地语义，返回新列表）。

    · 个人布局里的看板按 pos 在前；个人布局没有的看板（新建等）
      按默认布局（boards.sort）顺序追加在尾部 —— 新看板永远可见，不会丢。
    · 无个人布局时返回默认顺序（= 超管布局）。
    """
    personal = _personal_board_order(username)
    if not personal:
        return boards
    pos = {bid: i for i, bid in enumerate(personal)}
    head = [b for b in boards if b['board_id'] in pos]
    tail = [b for b in boards if b['board_id'] not in pos]
    head.sort(key=lambda b: pos[b['board_id']])
    return head + tail


@app.get('/api/workgroups')
def get_workgroups(username: str = Depends(require_auth)):
    """工作组管理：返回树形工作组架构 + 全部看板列表（供板块绑定配置）

    · 普通用户返回其可见看板（与 /api/me 口径一致）；
    · **架构负责人额外能看到「本部门架构下所有看板」**（2026-11-03 用户反馈）：
      部门长/组长需要能给子组绑定本部门架构下的看板，只给「可见的」不够用。
      这里的看板列表**仅用于【架构管理】的绑定勾选池**，
      不改变 /api/me 的 boards，也不改变任何读接口的可见性口径。
    """
    all_boards = _all_boards()
    visible, _cols = user_allowed(username)
    if visible is not None:
        all_boards = [b for b in all_boards if b['board_id'] in visible]
    # 架构负责人：补上「管辖范围内」的看板（自己负责的节点 + 其后代所绑定的看板）
    if not is_admin(username):
        scope = _arch_scope_nodes(dbq, username)
        if scope:
            owned = _dept_owned_boards()
            wg_by_id = {r['id']: dict(r) for r in dbq('SELECT id, boards FROM workgroups')}
            nmap = _org_node_map()
            extra = set()
            for nid in scope:
                node = nmap.get(nid)
                if node:
                    extra |= _node_arch_boards(node, owned=owned, wg_by_id=wg_by_id, nmap=nmap)
            if extra:
                _known = {b['board_id'] for b in all_boards}
                all_boards = all_boards + [b for b in _all_boards()
                                           if b['board_id'] in extra and b['board_id'] not in _known]
    # 绑定候选口径（2026-11-04）：非管理员在绑定勾选池里只能看到/选择
    # **自己是负责人或参与人**的看板（加上各节点已绑定的，见前端保底）。
    # 这里把「我的可绑看板」并进 all_boards（负责人不放大可见性 → 可能不在可见集里，
    # 但绑定操作需要能选到它）；bindable_board_ids 供前端过滤勾选池。
    bindable_ids = None
    binding_scope = 'admin'
    if not is_admin(username):
        base = _my_bindable_boards(username)
        binding_scope = 'own'
        # 架构负责人（中心负责人/总经理/部门长，2026-11-05 扩）：候选池并入**管辖架构下全部看板**（宽池）
        arows = dbq("SELECT a.node_id FROM org_appointments a"
                    " JOIN team_members m ON m.id=a.member_id"
                    " WHERE m.account=? AND a.role_key IN ('center_head','gm','dept_head')",
                    (username,))
        if arows:
            binding_scope = 'arch'
            owned = _dept_owned_boards()
            wg_by_id = {r['id']: dict(r) for r in dbq('SELECT id, boards FROM workgroups')}
            nmap = _org_node_map()
            kids = defaultdict(list)
            for r in dbq('SELECT id, parent_id FROM org_nodes'):
                kids[r['parent_id']].append(r['id'])
            aroots, stack = set(), [r['node_id'] for r in arows]
            while stack:
                nid = stack.pop()
                if nid in aroots:
                    continue
                aroots.add(nid)
                stack.extend(kids.get(nid, []))
            for nid in aroots:
                node = nmap.get(nid)
                if node:
                    base |= _node_arch_boards(node, owned=owned, wg_by_id=wg_by_id, nmap=nmap)
        bindable_ids = sorted(base)
        _known = {b['board_id'] for b in all_boards}
        all_boards = all_boards + [b for b in _all_boards()
                                   if b['board_id'] in set(bindable_ids)
                                   and b['board_id'] not in _known]
    # T-267c：架构树「板块：名称」需要完整名称映射 —— 节点绑定（workgroups.boards）
    # 与部门归属（board_config）引用的看板可能超出当前用户可见集/可绑集，
    # 表现为树上显示原始 board_id。这里仅补齐 {board_id, board_name} 条目供前端
    # boardNames() 解析显示，不改变 bindable_board_ids（绑定勾选池）与可见性口径。
    _known_ids = {b['board_id'] for b in all_boards}
    _bound_ids = set()
    for r in dbq('SELECT boards FROM workgroups'):
        for b in (r['boards'] or '').split(','):
            if b.strip():
                _bound_ids.add(b.strip())
    for _s in _dept_owned_boards().values():
        _bound_ids |= _s
    if _bound_ids - _known_ids:
        _name_of = {b['board_id']: b['board_name'] for b in _all_boards()}
        all_boards = all_boards + [{'board_id': b, 'board_name': _name_of.get(b, b),
                                    'creator': '', 'archived_at': '', 'archived_by': ''}
                                   for b in sorted(_bound_ids - _known_ids)]
    # T-267i155：封存看板不进绑定勾选池 / 名称映射 —— 封存即视为与架构解除挂靠，
    # 架构管理不再展示、也无法再次勾选（启用后需重新绑定）。
    _arch = _archived_board_ids()
    if _arch:
        all_boards = [b for b in all_boards if b['board_id'] not in _arch]
        if bindable_ids is not None:
            bindable_ids = [b for b in bindable_ids if b not in _arch]
    return {'groups': _wg_tree(_wg_rows()), 'all_boards': all_boards,
            'bindable_board_ids': bindable_ids, 'binding_scope': binding_scope}

@app.get('/api/org')
def get_org_alias(username: str = Depends(require_auth)):
    """兼容别名：/api/org 重定向到 /api/workgroups"""
    return get_workgroups(username)

@app.get('/api/groups')
def get_groups_alias(username: str = Depends(require_auth)):
    """兼容别名：平铺工作组列表（成员管理的工作组选择用）"""
    return {'groups': _wg_rows()}

class WgNodeReq(BaseModel):
    name: str
    parent_id: int = 0
    leader: str = ''
    function: str = ''
    boards: str = ''

def _check_leader(leader):
    """组长必须在团队成员中存在，否则抛 400（数据库层双重校验）"""
    if leader and not dbq('SELECT 1 FROM team_members WHERE name=?', (leader,)):
        raise HTTPException(400, f'组长「{leader}」不在团队成员列表中')

def _norm_boards(raw: str) -> str:
    """规范化板块绑定：不允许'*'（全部看板仅限最顶层系统锁定）；逗号分隔去重"""
    raw = (raw or '').strip()
    if not raw:
        return ''
    if raw == '*':
        raise HTTPException(400, '不能选择「全部看板」，请明确勾选具体看板')
    seen = []
    for b in raw.split(','):
        b = b.strip()
        if b and b not in seen:
            seen.append(b)
    return ','.join(seen)

def _is_root_wg(gid: int) -> bool:
    """是否最顶层工作组（财务中心）"""
    return bool(dbq('SELECT 1 FROM workgroups WHERE id=? AND parent_id=0', (gid,)))

def _check_child_boards(parent_id: int, boards: str):
    """子工作组板块不得超出上级部门绑定范围（父未绑定/绑定'*' → 子自由）"""
    if not parent_id:
        return
    p = dbq('SELECT boards FROM workgroups WHERE id=?', (parent_id,))
    if not p:
        return
    pb = (p[0]['boards'] or '').strip()
    if not pb or pb == '*':
        return
    if boards == '*':
        raise HTTPException(400, '上级已绑定板块，子级不能设为「全部看板」，请选择上级范围内的板块')
    sub = set(x for x in boards.split(',') if x)
    pset = set(x for x in pb.split(',') if x)
    if not sub <= pset:
        raise HTTPException(400, '子级板块超出上级部门的绑定范围')

def _wg_node_id(gid):
    """工作组 → 其下小组节点（group/special，取第一个）。"""
    r = dbq("""SELECT id FROM org_nodes WHERE wg_id=? AND node_type IN ('group','special')
                  AND IFNULL(deleted,0)=0 ORDER BY id LIMIT 1""", (gid,))
    return int(r[0]['id']) if r else 0


def _sync_board_bind(gid: int, new_boards: str, by: str = 'system', old_boards: str = None):
    """T-267i382：看板绑定**关联迭代** —— 保存工作组时做 diff：
       · 新加入的看板：若已被别的小组占用 → **终止旧区间**（移组），再开新区间；
       · 从本组移除的看板：终止本组区间。
    同一时刻每条看板最多一条 `end_at IS NULL` 的记录（唯一索引兜底）。"""
    nid = _wg_node_id(gid)
    if not nid:
        return {'moved': [], 'ended': []}
    want = {x.strip() for x in (new_boards or '').split(',') if x.strip()}
    now = time.strftime('%Y-%m-%d %H:%M:%S')
    moved, ended = [], []
    # 本组当前绑定
    cur = {r['board_id']: r for r in dbq(
        'SELECT board_id, node_id FROM board_group_bind WHERE node_id=? AND end_at IS NULL', (nid,))}
    for b in want:
        if b in cur:
            continue
        old = dbq('SELECT id, node_id FROM board_group_bind WHERE board_id=? AND end_at IS NULL', (b,))
        if old:
            dbe('UPDATE board_group_bind SET end_at=?, reason=? WHERE id=?',
                (now, '移组至 node=%s（%s）' % (nid, by), old[0]['id']))
            moved.append((b, old[0]['node_id'], nid))
        dbe('''INSERT INTO board_group_bind (board_id, node_id, start_at, end_at, created_by, reason)
               VALUES (?,?,?,NULL,?,?)''', (b, nid, now, by, '看板挂载/移组'))
    # ⚠️ 只有明确给了**旧列表**才终止解绑，避免调用方传部分列表时误伤本组其它看板
    _old = None if old_boards is None else {x.strip() for x in (old_boards or '').split(',') if x.strip()}
    for b, r in cur.items():
        if b not in want and (_old is None or b in _old):
            dbe('UPDATE board_group_bind SET end_at=?, reason=? WHERE board_id=? AND node_id=? AND end_at IS NULL',
                (now, '从工作组移除（%s）' % by, b, nid))
            ended.append(b)
    return {'moved': moved, 'ended': ended}


def _cascade_boards(gid: int, new_boards: str):
    """父工作组板块权限变更后的级联清理：后代中超出新父范围的看板同步移除。
    new_boards 为 '*' 或 ''（不限制）时后代保持不变；否则后代的 '*' 降级为新父范围、
    列表则裁剪为交集；清理后为空则置 ''（未绑定）。"""
    if not new_boards or new_boards == '*':
        return
    pset = set(x for x in new_boards.split(',') if x)
    rows = _wg_rows()
    children = defaultdict(list)
    for r in rows:
        children[r['parent_id']].append(r)
    changed = []

    def walk(pid):
        for c in children.get(pid, []):
            b = (c['boards'] or '').strip()
            if b:
                if b == '*':
                    nb = new_boards
                else:
                    nb = ','.join(sorted(set(x for x in b.split(',') if x) & pset))
                if nb != b:
                    dbe('UPDATE workgroups SET boards=? WHERE id=?', (nb, c['id']))
                    changed.append((c['name'], b, nb))
            walk(c['id'])
    walk(gid)
    return changed

@app.post('/api/workgroups')
def add_wg_node(req: WgNodeReq, username: str = Depends(require_admin), request: Request = None):
    name = req.name.strip()
    if not name:
        raise HTTPException(400, '工作组名称不能为空')
    if not req.parent_id:
        raise HTTPException(400, '顶层工作组由系统管理（财务中心），请在顶层下新增部门')
    if req.parent_id and not dbq('SELECT 1 FROM workgroups WHERE id=?', (req.parent_id,)):
        raise HTTPException(400, '上级工作组不存在')
    _check_leader(req.leader.strip())
    boards = _norm_boards(req.boards)
    _check_child_boards(req.parent_id, boards)
    try:
        dbe('INSERT INTO workgroups (name, parent_id, leader, function, boards) VALUES (?,?,?,?,?)',
            (name, req.parent_id, req.leader.strip(), req.function.strip(), boards))
    except sqlite3.IntegrityError:
        raise HTTPException(409, '同级下已存在同名工作组')
    audit_log(username, client_ip(request), 'group_create', f'工作组 {name}', f'新增工作组节点（上级 id={req.parent_id}，板块绑定：{boards or "未绑定"}）', 'success')
    return {'ok': True}

@app.post('/api/org')
def add_org_alias(req: WgNodeReq, username: str = Depends(require_admin), request: Request = None):
    """兼容别名：/api/org 映射到 /api/workgroups"""
    return add_wg_node(req, username, request)

@app.put('/api/workgroups/{gid}')
def update_wg_node(gid: int, req: WgNodeReq, username: str = Depends(require_admin), request: Request = None):
    name = req.name.strip()
    # T-267i102：字数限制（前后端同源）
    text_check_field('org_group_name', name)
    if not name:
        raise HTTPException(400, '工作组名称不能为空')
    if not dbq('SELECT 1 FROM workgroups WHERE id=?', (gid,)):
        raise HTTPException(404, '工作组不存在')
    if req.parent_id:
        if req.parent_id == gid:
            raise HTTPException(400, '上级工作组不能是自身')
        # 防环：新父不能是自身的后代
        rows = _wg_rows()
        def is_desc(pid, target):
            for r in rows:
                if r['parent_id'] == pid:
                    if r['id'] == target:
                        return True
                    if is_desc(r['id'], target):
                        return True
            return False
        if is_desc(gid, req.parent_id):
            raise HTTPException(400, '上级工作组不能是自己的下级')
    if dbq('SELECT 1 FROM workgroups WHERE parent_id=? AND name=? AND id!=?', (req.parent_id, name, gid)):
        raise HTTPException(409, f'同级下已存在同名工作组「{name}」')
    _check_leader(req.leader.strip())
    if _is_root_wg(gid):
        # 最顶层（财务中心）：板块锁定为全部看板，不可修改调整、不可变更上级
        if req.parent_id:
            raise HTTPException(403, '最顶层工作组不可变更上级')
        boards = '*'
        if req.boards and req.boards != '*':
            raise HTTPException(403, '最顶层工作组锁定全部看板，不可修改板块权限')
    else:
        boards = _norm_boards(req.boards)
    _check_child_boards(req.parent_id, boards)
    # T-267i238：一个看板只能绑定一个小组 —— 已被其他小组绑定的看板不可再选（后端兜底）
    _old_wg = dbq('SELECT boards FROM workgroups WHERE id=?', (gid,))
    _old_boards = (_old_wg[0]['boards'] if _old_wg else '') or ''
    _new_only = {x.strip() for x in str(boards or '').split(',') if x.strip()} - \
                {x.strip() for x in str(_old_boards or '').split(',') if x.strip()}
    _conf = _binding_conflicts(_new_only, gid)
    if _conf:
        raise HTTPException(409, '看板已被其他小组绑定：' + '、'.join('%s（%s）' % (b, n) for b, n in _conf))
    dbe('UPDATE workgroups SET name=?, parent_id=?, leader=?, function=?, boards=? WHERE id=?',
        (name, req.parent_id, req.leader.strip(), req.function.strip(), boards, gid))
    # 父级板块收缩 → 级联清理后代超范围看板
    cascade = _cascade_boards(gid, boards)
    _apply_binding_side_effects(gid, _old_boards, boards)   # T-267i238：解绑清人员 / 绑定同步负责人
    _sync_board_bind(gid, boards, username, _old_boards)    # T-267i382：绑定表关联迭代（移组/解绑）
    audit_log(username, client_ip(request), 'group_update', f'工作组 {name} (id={gid})',
              '更新工作组信息/上级/板块绑定' + (f'；级联调整 {len(cascade)} 个子级板块' if cascade else ''), 'success')
    return {'ok': True}

@app.put('/api/org/{gid}')
def update_org_alias(gid: int, req: WgNodeReq, username: str = Depends(require_admin), request: Request = None):
    """兼容别名：/api/org 映射到 /api/workgroups"""
    return update_wg_node(gid, req, username, request)

@app.delete('/api/workgroups/{gid}')
def del_wg_node(gid: int, username: str = Depends(require_admin), request: Request = None):
    if _is_root_wg(gid):
        raise HTTPException(403, '最顶层工作组（财务中心）不可删除')
    if not dbq('SELECT 1 FROM workgroups WHERE id=?', (gid,)):
        raise HTTPException(404, '工作组不存在')
    if dbq('SELECT 1 FROM workgroups WHERE parent_id=?', (gid,)):
        raise HTTPException(409, '请先删除该工作组下的子工作组')
    g = dbq('SELECT name FROM workgroups WHERE id=?', (gid,))[0]['name']
    dbe('DELETE FROM workgroups WHERE id=?', (gid,))
    # 同步清理成员工作组引用：删除工作组后，所有成员 workgroups 字段中的该工作组名一并移除（防止残留）
    removed_cnt = 0
    for r in dbq('SELECT id, workgroups FROM team_members'):
        gs = [x.strip() for x in (r['workgroups'] or '').split(';') if x.strip()]
        if g in gs:
            nf = [x for x in gs if x != g]
            dbe('UPDATE team_members SET workgroups=? WHERE id=?', (';'.join(nf), r['id']))
            removed_cnt += 1
    audit_log(username, client_ip(request), 'group_delete', f'工作组 {g} (id={gid})',
              f'删除工作组节点；同步清理 {removed_cnt} 名成员的工作组引用', 'success')
    return {'ok': True}

@app.delete('/api/org/{gid}')
def del_org_alias(gid: int, username: str = Depends(require_admin), request: Request = None):
    """兼容别名：/api/org 映射到 /api/workgroups"""
    return del_wg_node(gid, username, request)


# ================================================================
# ---------------- API：组织架构（新模型） ----------------
#
# 三层实体：
#   org_nodes        架构节点（中心 / 部门 / 常规小组 / 专项小组）
#   org_roles        岗位定义（节点类型 → 可设岗位，唯一槽位 vs 可多人）
#   org_appointments 任职关系（人 × 节点 × 岗位，支持一人多岗、多组织任职）
#
# 层级规则（_check_parent_ok）：
#   center  → parent_id 必须为 0，且全局唯一
#   dept    → parent 必须是 center
#   group   → parent 必须是 dept
#   special → parent 可以是 center 或 dept（跨部门专项组）
#
# 角色唯一性：
#   unique_slot=1 的岗位（中心负责人/总经理/部门长/组长）在节点内至多一人，
#   由 DB 的 partial unique index ux_org_unique_slot 强制兜底，
#   应用层再校验一次给出友好错误（DB 报错是英文）。
#
# 多重归属：
#   org_appointments 是 (node_id, member_id, role_key) 的组合，
#   同一人可在多个节点任职（多组织），也可在同一节点兼任多个岗位（一人多岗）。
# ================================================================
ORG_TYPES = ('center', 'dept', 'group', 'special')
ORG_TYPE_NAMES = {'center': '中心', 'dept': '部门', 'group': '常规小组', 'special': '专项小组'}
# 各节点类型允许的**父节点类型**
#   center  → 无父（parent_id=0）
#   dept    → center
#   group   → dept
#   special → center / dept（专项组可挂中心或部门，跨部门协作）
ORG_PARENT_RULES = {
    'center':  set(),
    'dept':    {'center'},
    'group':   {'dept'},
    'special': {'center', 'dept'},
}
# 父节点类型 → 该父节点下允许挂的子节点类型（用于「父级视角」的提示与校验）
ORG_CHILD_RULES = {
    'center':  {'dept', 'special'},
    'dept':    {'group', 'special'},
    'group':   set(),
    'special': set(),
}

def _binding_manager_nodes(username: str) -> set:
    """绑定管理员节点集（2026-11-04 用户需求）：

    看板绑定操作的执行角色 = **部门长 或 小组组长**（管理员另行放行）。
    判定 = 担任 dept_head / group_leader 的节点**及其全部后代**
    （部门长管理本部门架构下 —— 与 2026-11-03「本部门架构下所有看板」口径一致；
    小组组长只管自己那一级）。中心负责人/总经理等其它岗位**不含**在内。
    """
    rows = dbq("""SELECT a.node_id FROM org_appointments a
                  JOIN team_members m ON m.id=a.member_id
                  WHERE m.account=? AND a.role_key IN ('dept_head','group_leader')""",
               (username,))
    if not rows:
        return set()
    kids = defaultdict(list)
    for r in dbq('SELECT id, parent_id FROM org_nodes'):
        kids[r['parent_id']].append(r['id'])
    out, stack = set(), [r['node_id'] for r in rows]
    while stack:
        nid = stack.pop()
        if nid in out:
            continue
        out.add(nid)
        stack.extend(kids.get(nid, []))
    return out


def _my_bindable_boards(username: str) -> set:
    """我可作为绑定候选的看板（2026-11-04 用户需求）：

    = 我是**负责人**（boards.owner）或**参与人**（该看板下任一板块的
    board_columns.participants 含我的账号）。看板级参与人机制已下线（2026-11-02），
    此处「参与人」取板块参与人 —— 与板块编辑弹窗里的负责人/参与人配置同源。
    ⚠️ 只约束「绑定看板」这一操作，不影响看板展示/编辑权限体系（二者独立）。
    """
    out = {r['board_id'] for r in
           dbq('SELECT board_id FROM boards WHERE owner=? AND owner<>?', (username, ''))}
    for r in dbq("SELECT board_id, participants FROM board_columns"
                 " WHERE participants IS NOT NULL AND participants<>''"):
        if username in [x.strip() for x in (r['participants'] or '').split(',')]:
            out.add(r['board_id'])
    return out


def _syn_default_depts(username: str) -> set:
    """T-211 综合看板：默认可见（= 可编辑）的**架构节点**集合（dept + center）。

    默认可见角色（用户需求）：部门长 / 总经理 / 中心负责人 / 管理员 / 超管。
    · 管理员/超管 或 PERM_ENABLED=False → 全部架构节点（含财务中心 center）
    · center 级负责岗位（center_head / gm，任一 center 节点任命）→ 全部
    · dept_head → 该部门自身
    （追加可见人员走 syn_config_member 归属表，不含在本集合 —— 追加人员
      不可见【综合配置】按钮，所以两个集合必须分开维护。）
    """
    syn_nodes = {r['id'] for r in
                 dbq("SELECT id FROM org_nodes WHERE node_type IN ('dept','center')")}
    if not PERM_ENABLED or username == SUPER_ADMIN or is_admin(username):
        return syn_nodes
    rows = dbq("""SELECT DISTINCT a.node_id, n.node_type FROM org_appointments a
                  JOIN team_members m ON m.id=a.member_id
                  JOIN org_nodes n ON n.id=a.node_id
                  WHERE m.account=? AND a.role_key IN ('center_head','gm','dept_head')""",
               (username,))
    appointed = {r['node_id'] for r in rows}
    if any(r['node_type'] == 'center' for r in rows):
        return syn_nodes
    return appointed & syn_nodes


@app.middleware('http')
async def _syn_grant_middleware(request, call_next):
    """T-229：请求带 syn_depts（综合模式进入时前端自动附带）→ 计算该用户的
    综合可见权授予并存入请求作用域上下文，user_allowed 返回前应用。
    作用域严格限定：仅携带参数的请求生效（综合模式内），普通请求不变。"""
    tok = None
    try:
        sd = request.query_params.get('syn_depts') or ''
        if sd:
            auth = request.headers.get('authorization') or ''
            uname = verify_token(auth[7:]) if auth.startswith('Bearer ') else None
            if uname:
                nids = []
                for x in sd.split(','):
                    x = x.strip()
                    if x.lstrip('-').isdigit():
                        nids.append(int(x))
                if nids:
                    gb, gc = _syn_grant(uname, nids)
                    tok = _SYN_CTX.set({'username': uname, 'boards': gb, 'cols': gc})
    except Exception:
        pass
    try:
        return await call_next(request)
    finally:
        if tok is not None:
            _SYN_CTX.reset(tok)


def _syn_grant(username: str, nids):
    """T-229 综合看板可见权授予：对每个 syn 架构，
    适用配置（追加成员=邀请人配置；配置人员=自己）白名单内的看板，
    以**配置人**的可见性为口径授予当前用户（综合模式作用域）。

    返回 (grant_boards:set, col_grant:dict{board_id: set(col_id)|None})，
    None 列集 = 该看板全部板块放开（空白名单架构）。
    仅授予用户有综合看板能力位（默认可见 ∪ 追加）的架构；越权 nid 跳过。"""
    grant_boards, col_grant = set(), {}
    dedit = _syn_default_depts(username)
    dextra = _syn_extra_depts(username)
    for nid in nids:
        if nid not in dedit and nid not in dextra:
            continue   # 无综合能力位的架构不授予
        cfg = _syn_cfg_for(username, nid)
        owner = cfg['owner'] or username
        ob, _oc = user_allowed(owner)          # 配置人可见口径
        subtree = _syn_scope_board_ids(nid)    # T-244：中心不含部门节点
        bset = subtree
        if ob is not None:
            bset = bset & ob                    # 只授配置人自己能看到的看板
        # T-244：历史白名单里可能留着**作用域外**的板块（旧口径按中心整棵子树保存的）
        # → 先按作用域剔除，剔空的按「空白名单 = 本作用域全部看板」处理，与前端装载一致
        wl = [x for x in cfg['columns'].split(',') if x and x.split('::')[0] in bset]
        if wl:
            wl_boards = {x.split('::')[0] for x in wl}
            bset = bset & wl_boards
            keys = set(wl)
            if bset:
                marks = ','.join('?' * len(bset))
                for r in dbq('SELECT col_key, column_id, board_id FROM board_columns '
                             'WHERE board_id IN (%s)' % marks, tuple(bset)):
                    if r['col_key'] in keys:
                        col_grant.setdefault(r['board_id'], set()).add(r['column_id'])
            for b in bset:
                col_grant.setdefault(b, set())
        else:
            for b in bset:
                col_grant[b] = None             # 空白名单架构 → 全部板块放开
        grant_boards |= bset
    return grant_boards, col_grant


def _syn_write_denied(username: str, card_id: str = '', board_id: str = '', column_id: str = '') -> bool:
    """T-239（2026-11-26 用户需求）：综合追加人员的**写权限护栏**。

    规则：被追加人员接受方案后同步获得相应板块的**查看与评论**权限；数据变更
    （新增/删除/修改事项、待办、每周进展、移动、指派等）一律禁止 —— 但**仅针对
    无任何原生身份**的纯粹追加者：
    · 拥有任何原生身份（事项/板块/看板负责人、参与人、架构任命等，哪怕只是参与人）
      → 返回 False（保持原有权限，由权限内核按身份档位判定，不受综合授予影响）；
    · 管理员/超管 → 放行；
    · 非综合模式请求（_SYN_CTX 为空）→ 放行（此时相关看板本就不可见）；
    · PERM_ENABLED=False（内核未加载）→ 以原生可见性为界 fail-safe
      （原生不可见的看板禁止变更）。
    """
    if not _SYN_CTX.get():
        return False
    if is_admin(username) or username == SUPER_ADMIN:
        return False
    if PERM_ENABLED:
        try:
            chain = perm_chain(card_id=card_id or None,
                               board_id=board_id or None,
                               column_id=column_id or None)
            return not has_role(dbq, username, chain, LV_PARTICIPANT)
        except Exception:
            return False
    # 内核未加载 → 原生可见性为界（fail-safe）
    try:
        bid = board_id
        if not bid and card_id:
            row = dbq('SELECT board_id FROM cards WHERE card_id=? AND deleted=0', (card_id,))
            bid = row[0]['board_id'] if row else ''
        if not bid:
            return False
        raw_b, _rc = _user_allowed_impl(username)
        return raw_b is not None and bid not in raw_b
    except Exception:
        return False


def _syn_extra_depts(username: str) -> set:
    """T-211/T-224：用户被【综合配置】追加为可见人员的部门节点集合。
    T-224 起追加归属在 syn_config_member（UNIQUE(dept,member)，先到先得）。
    T-235：用户已接收方案（syn_scheme_member，含已退出）的架构同样计入
    能力位 —— 退出全部方案后仍可打开选择弹窗重新选择。"""
    out = set()
    try:
        for r in dbq('SELECT dept_node_id FROM syn_config_member WHERE member=?', (username,)):
            out.add(r['dept_node_id'])
    except Exception:
        pass   # 表未迁移（旧库）时按「无追加」处理
    try:
        for r in dbq('SELECT DISTINCT dept_node_id FROM syn_scheme_member WHERE username=?',
                     (username,)):
            out.add(r['dept_node_id'])
    except Exception:
        pass
    return out


def _syn_owner_display(account: str) -> str:
    """T-246：方案发起人的**显示名**（方案选择弹窗 / 邀请弹窗 / 通知用）。

    规则（用户 2026-11-26 16:30：邀请来的方案要显示邀请人的姓名）：
      · 账号绑定了成员档案 → 成员姓名；
      · 内置超管 admin 无成员档案 → 「管理员」；
      · 其余没有档案的账号 → 原样回账号（不编造姓名）。
    """
    acc = (account or '').strip()
    if not acc:
        return ''
    name = _member_display_name(acc)
    if name:
        return name
    return '管理员' if acc == SUPER_ADMIN else acc


def _syn_cfg_for(username: str, nid: int):
    """T-224/T-233/T-235/T-245：用户对某部门的**适用配置**。

    · 配置人员（默认可见人员）→ 选择态优先，无选择行时取本人名下**第一份方案**
      （T-245：默认/外部显示方案概念取消 —— 现在进综合看板必须先过方案选择弹窗，
      不再有"默认看哪份"的设置）。
    · 追加成员（T-235 选择态优先）→ syn_scheme_member 中 status='active' 的
      **已接收方案**（可多个 —— 不同发起人邀请；白名单取**并集**，任一方案
      空白名单 = 全部板块放开）；owner 取第一个命中方案的配置人（可见口径）。
      用户已全部退出 → 空白名单为空串？否 —— 无 active 行时按下方旧路径/兜底。
    · 旧库兼容（无 syn_scheme_member 行）：沿用 syn_config_member 归属 →
      配置人名下包含该成员的方案。
    · 旧库兜底：syn_scheme 无该 (dept, owner) 行时回落 syn_board_config（迁移前的库）。
    返回 dict{columns, extra_members, owner}；无任何配置 → 空白名单/空追加。
    """
    empty = {'columns': '', 'extra_members': '', 'owner': ''}

    def _rows_of(owner):
        return dbq('SELECT id, name, columns, extra_members FROM syn_scheme '
                   'WHERE dept_node_id=? AND owner=? ORDER BY id', (nid, owner))

    def _pick(rows):
        r = rows[0]          # T-245：按方案建立顺序取第一份，不再有默认设置
        return {'columns': r['columns'] or '', 'extra_members': r['extra_members'] or ''}

    # T-237：用户选择态**优先**（含配置人勾选自己方案的接收行 —— 方案选择弹窗落库后生效）
    try:
        sel = dbq("""SELECT s.columns, s.owner, s.extra_members FROM syn_scheme_member sm
                     JOIN syn_scheme s ON s.id=sm.scheme_id
                     WHERE sm.dept_node_id=? AND sm.username=? AND sm.status='active'
                     ORDER BY s.id""", (nid, username))
    except Exception:
        sel = []
    if sel:
        cols = set()
        all_free = False
        for r in sel:
            wl = [x.strip() for x in (r['columns'] or '').split(',') if x.strip()]
            if not wl:
                all_free = True        # 空白名单方案 = 全部板块 → 并集放开
            else:
                cols.update(wl)
        return {'columns': '' if all_free else ','.join(sorted(cols)),
                'extra_members': ';'.join(sorted({x.strip() for r in sel
                                                  for x in (r['extra_members'] or '').split(',') if x.strip()})),
                'owner': sel[0]['owner']}
    _has_rows = True
    try:
        _has_rows = bool(dbq("""SELECT 1 FROM syn_scheme_member sm
                                JOIN syn_scheme s ON s.id=sm.scheme_id
                                WHERE sm.dept_node_id=? AND sm.username=? LIMIT 1""", (nid, username)))
    except Exception:
        _has_rows = False
    if not _has_rows:
        # 无任何选择行：配置人 → 本人名下**外部显示方案**（原默认行为，T-237 保持兼容）；
        # 非配置人 → 走下方旧归属/兜底
        rows = _rows_of(username)
        if rows:
            return dict(_pick(rows), owner=username)
    else:
        return empty   # 用户有选择行但全部退出 → 综合视图为空（可在弹窗重新选择）
    m = dbq('SELECT owner FROM syn_config_member WHERE dept_node_id=? AND member=?', (nid, username))
    if not m:
        return empty
    owner = m[0]['owner']
    orows = _rows_of(owner)
    if orows:
        # 成员适配的方案（校验保证同 owner 名下唯一命中）
        for r in orows:
            if username in {x.strip() for x in (r['extra_members'] or '').split(',') if x.strip()}:
                return {'columns': r['columns'] or '', 'extra_members': r['extra_members'] or '',
                        'owner': owner}
        return dict(_pick(orows), owner=owner)
    # 旧库兜底（syn_scheme 迁移前 / 行缺失）
    legacy = dbq('SELECT columns, extra_members, owner FROM syn_board_config '
                 'WHERE dept_node_id=? AND owner=?', (nid, owner))
    if legacy:
        return {'columns': legacy[0]['columns'] or '', 'extra_members': legacy[0]['extra_members'] or '',
                'owner': owner}
    return empty


def _syn_subtree_member_candidates(nid: int):
    """T-211：追加可见人员的候选池（账号 → 姓名）。

    T-235（2026-11-25 用户需求2）：范围扩展 —— **除 admin 以外的全部用户**均可被
    选为追加可见人，不再限定架构子树/中心全员（原跨部门约束废止）。
    账号来源 = users 登录账号表（排除 admin），姓名经 team_members 映射
    （无档案行时回退账号本身）。
    """
    out = {}
    for r in dbq("SELECT username FROM users WHERE username<>'' AND username<>'admin'"):
        nm = r['username']
        mrow = dbq('SELECT name FROM team_members WHERE account=? LIMIT 1', (nm,))
        out[nm] = (mrow[0]['name'] if mrow else '') or nm
    return [{'account': a, 'name': n} for a, n in sorted(out.items(), key=lambda x: x[1])]


def _syn_scope_board_ids(nid: int):
    """T-244（2026-11-26 用户需求）：综合配置/综合看板的**看板作用域**。

    作用域 = 「除部门节点外的组织架构」范围内挂载的看板（board_config.dept_node_id）：
      · 部门（dept）→ 该部门 + 其下属小组，原口径不变；
      · 中心（center）→ **只含中心本级**（及直属专项小组），**跳过其下各部门**
        （dept）及其下属小组 —— 选「财务中心」不再等于选中整个财务中心；
        部门看板由各部门自己的综合配置负责，避免同一批看板被中心与部门重复配置。

    调用点（四处必须一致，否则弹窗可选项/保存校验/实际聚合三者会打架）：
      GET /api/syn-config（弹窗可勾选清单）、PUT /api/syn-config（白名单越界校验）、
      _syn_grant（综合模式可见权授予）、GET /api/syn-boards（实际聚合看板）。
    """
    node = _org_node(nid)
    if not node:
        return set()
    rows = [dict(r) for r in dbq('SELECT id, parent_id, node_type FROM org_nodes')]
    ntype = {r['id']: r['node_type'] for r in rows}
    kids = defaultdict(list)
    for r in rows:
        kids[r['parent_id']].append(r['id'])
    skip_dept = node['node_type'] == 'center'
    scope, stack = set(), [nid]
    while stack:
        x = stack.pop()
        if x not in ntype or x in scope:
            continue
        if skip_dept and x != nid and ntype[x] == 'dept':
            continue              # 中心作用域跳过部门节点（其下级小组成员也不再下探）
        scope.add(x)
        stack.extend(kids.get(x, []))
    if not scope:
        return set()
    # T-247：走统一归属解析（dept_node_id 失效时按归属部门名回退），
    # 否则「归属财务中心」但 id 残留失效的看板会被这条 IN 查询漏掉。
    owned = _dept_owned_boards()
    out = set()
    for x in scope:
        out |= owned.get(x, set())
    return out


@app.get('/api/syn-config')
def get_syn_config(dept_node_id: int, username: str = Depends(require_auth)):
    """T-211 综合看板配置读取（配置弹窗与模式进入共用）。

    可见性：默认可见人员（部门长/总经理/中心负责人/管理员/超管）∪ 追加人员。
    can_edit = 默认可见人员（追加人员不可编辑）。候选池仅编辑者需要。
    """
    node = _org_node(dept_node_id)
    if not node or node['node_type'] not in ('dept', 'center'):
        raise HTTPException(404, '部门架构不存在')
    default_depts = _syn_default_depts(username)   # T-267i297：文书无综合配置编辑权
    extra_depts = _syn_extra_depts(username)
    if dept_node_id not in default_depts and dept_node_id not in extra_depts:
        raise HTTPException(403, '你无权查看该部门的综合看板')
    cfg = _syn_cfg_for(username, dept_node_id)   # T-224：编辑者=自己那份；追加成员=归属配置人员的
    can_edit = dept_node_id in default_depts
    # 弹窗勾选清单：**作用域**内可见看板 → 板块级清单（T-211-cis 用户反馈颗粒度：
    # 看板选项下折叠展开板块，按板块勾选）。columns 白名单语义随之改为 col_key 集合；
    # T-244：中心节点的作用域不含其下部门（见 _syn_scope_board_ids）。
    all_boards = []
    if can_edit:
        boards_v, _cv = user_allowed(username)
        subtree_boards = _syn_scope_board_ids(dept_node_id)
        for r in dbq('SELECT board_id, board_name FROM boards WHERE archived=0 ORDER BY sort, board_id'):
            if r['board_id'] not in subtree_boards:
                continue
            if boards_v is not None and r['board_id'] not in boards_v:
                continue
            cols = [{'col_key': c['col_key'], 'column_name': c['column_name'],
                     'category': c['category'] or COLUMN_CATEGORY_DEFAULT}
                    for c in dbq('SELECT col_key, column_name, category FROM board_columns '
                                 'WHERE board_id=? ORDER BY rowid', (r['board_id'],))]
            all_boards.append({'board_id': r['board_id'], 'board_name': r['board_name'],
                               'columns': cols})
    inv_states = {r['member']: r['status'] for r in
                  dbq('SELECT member, status FROM syn_config_invite '
                      'WHERE dept_node_id=? AND owner=?', (dept_node_id, username))}
    # T-233：编辑者名下的**方案清单**（多方案管理；追加成员非编辑者不下发）
    # T-245：不再下发 is_display —— 默认/外部显示方案概念取消（选择态由用户每次在
    # 方案选择弹窗里决定，见 /api/syn-my-schemes 的 status）
    schemes = []
    if can_edit:
        for r in dbq('SELECT id, name, columns, extra_members FROM syn_scheme '
                     'WHERE dept_node_id=? AND owner=? ORDER BY id', (dept_node_id, username)):
            schemes.append({'id': r['id'], 'name': r['name'] or '',
                            'columns': [x for x in (r['columns'] or '').split(',') if x],
                            'extra_members': [x for x in (r['extra_members'] or '').split(',') if x]})
    return {'dept_node_id': dept_node_id, 'dept_name': node['name'],
            'node_type': node['node_type'],
            'columns': [x for x in cfg['columns'].split(',') if x],
            'extra_members': [x for x in cfg['extra_members'].split(',') if x],
            'schemes': schemes,                     # T-233 多方案（配置人视角）
            'invite_states': inv_states,
            'updated_by': cfg['owner'],
            'updated_at': '',
            'can_edit': can_edit,
            'all_boards': all_boards,
            'candidates': _syn_subtree_member_candidates(dept_node_id) if can_edit else []}


class SynSchemeIn(BaseModel):
    id: int = 0                # T-248：已有方案的 id（0=新建）。带 id 才是原地更新，
                               # 否则方案会被重建、id 漂移，别人邀请来的成员接收行随之丢失
    name: str = ''             # 方案名（空 → 自动「方案N」；同配置人同架构内唯一）
    columns: str = ''          # 板块白名单（逗号 col_key；空 = 全部板块）
    extra_members: str = ''    # 追加人员（逗号账号）


class SynConfigReq(BaseModel):
    columns: str = ''          # 旧版单配置字段（兼容：schemes 为空时编辑第一份方案）
    extra_members: str = ''
    schemes: List[SynSchemeIn] = []   # T-233 多方案（整体替换该配置人名下全部方案）
    display_index: int = -1    # T-245 起**忽略**：默认/外部显示方案概念已取消（兼容旧前端保留字段）


def _syn_save_member_mapping(nid: int, username: str, old_extra: set, new_extra: set,
                             scheme_for):
    """T-225/T-228/T-233/T-235：保存后的成员归属与邀请流（union diff）。

    scheme_for(member) → 该成员新适配的方案 id（邀请记录目标方案）。
    T-235（2026-11-25 用户需求3）：**全量邀请制** —— 首次追加也发邀请（不再即时生效），
    成员确认后加入方案并获接收登记；已生效（此前确认过本人邀请）的成员不再重复发。
    · 无归属 → 发邀请（pending），成员确认后生效；
    · 归属他人 → 发邀请（成员可接收多个发起人的方案，确认不互斥）；
    · 已确认过本人 → 直接生效（补登记方案接收）；
    · 移除成员 → 释放归属、撤销本人 pending 邀请（多方案下不再驱逐其他发起人方案）。
    返回新发邀请数。
    """
    mapping = {r['member']: r['owner'] for r in
               dbq('SELECT member, owner FROM syn_config_member WHERE dept_node_id=?', (nid,))}
    my_inv = {r['member']: r['status'] for r in
              dbq('SELECT member, status FROM syn_config_invite '
                  'WHERE dept_node_id=? AND owner=?', (nid, username))}
    invited = 0
    for m in sorted(new_extra - old_extra):
        cur = mapping.get(m)
        inv = my_inv.get(m)
        if cur == username:
            continue                      # 已生效（此前确认过本人邀请）
        if inv == 'confirmed':
            # 成员此前已确认过本人邀请（归属被后续其他确认覆盖）→ 直接重新生效
            dbe('UPDATE syn_config_member SET owner=? WHERE dept_node_id=? AND member=?',
                (username, nid, m))
            _syn_scheme_admit(nid, username, m, scheme_for(m) if scheme_for else None)
            _syn_scheme_receive(nid, m, scheme_for(m) if scheme_for else None, 'accepted')   # #129b：接受≠适用
            continue
        if inv in ('pending', 'rejected'):
            continue                  # 等待成员处理 / 已拒绝（保持为空）
        dbe('INSERT OR IGNORE INTO syn_config_invite (dept_node_id, member, owner, status, scheme_id) '
            'VALUES (?,?,?,?,?)', (nid, m, username, 'pending',
                                   scheme_for(m) if scheme_for else None))
        _syn_invite_notify(nid, m, username)
        invited += 1
    # 移除的成员：释放本人归属、撤销本人 pending 邀请；
    # T-235 多方案接收 —— 其他发起人的方案/邀请不受影响（不再「接手归属」）
    for m in sorted(old_extra - new_extra):
        if mapping.get(m) == username:
            dbe('DELETE FROM syn_config_member WHERE dept_node_id=? AND member=?', (nid, m))
        dbe("DELETE FROM syn_config_invite WHERE dept_node_id=? AND member=? AND owner=? AND status='pending'",
            (nid, m, username))
    return invited


def _syn_scheme_admit(nid: int, owner: str, member: str, scheme_id=None):
    """T-233：把成员写进 owner 名下指定方案的 extra_members（确认邀请/切换归属时用）。
    scheme_id 缺省/失效 → 落到该配置人**第一份方案**（T-245：默认方案概念取消）。"""
    srow = None
    if scheme_id:
        r = dbq('SELECT * FROM syn_scheme WHERE id=?', (scheme_id,))
        if r and r[0]['owner'] == owner and r[0]['dept_node_id'] == nid:
            srow = r[0]
    if srow is None:
        r = dbq('SELECT * FROM syn_scheme WHERE dept_node_id=? AND owner=? '
                'ORDER BY id LIMIT 1', (nid, owner))
        srow = r[0] if r else None
    if srow is None:
        return
    mems = {x.strip() for x in (srow['extra_members'] or '').split(',') if x.strip()}
    mems.add(member)
    dbe('UPDATE syn_scheme SET extra_members=?, updated_at=datetime(\'now\',\'localtime\') '
        'WHERE id=?', (','.join(sorted(mems)), srow['id']))


def _syn_scheme_expel(nid: int, owner: str, member: str):
    """T-233：把成员从 owner 名下**全部方案**的 extra_members 移除（拒绝邀请时）。"""
    for r in dbq('SELECT id, extra_members FROM syn_scheme WHERE dept_node_id=? AND owner=?',
                 (nid, owner)):
        mems = {x.strip() for x in (r['extra_members'] or '').split(',') if x.strip()}
        if member in mems:
            mems.discard(member)
            dbe('UPDATE syn_scheme SET extra_members=?, updated_at=datetime(\'now\',\'localtime\') '
                'WHERE id=?', (','.join(sorted(mems)), r['id']))


def _syn_scheme_receive(nid: int, member: str, scheme_id=None, status: str = 'active'):
    """T-235：登记/更新用户的**方案接收态**（syn_scheme_member）。

    接受邀请 → status='accepted'（已接收未勾选；弹窗勾选并确定 → active 进入综合视图）；用户在选择弹窗退出 →
    status='exited'（可重新选择）。scheme_id 缺省/失效 → 落到发起人外部显示方案。
    """
    if not scheme_id:
        return
    r = dbq('SELECT id FROM syn_scheme WHERE id=? AND dept_node_id=?', (scheme_id, nid))
    if not r:
        return
    dbe('INSERT INTO syn_scheme_member (dept_node_id, username, scheme_id, status) '
        'VALUES (?,?,?,?) ON CONFLICT(dept_node_id, username, scheme_id) '
        'DO UPDATE SET status=excluded.status, updated_at=datetime(\'now\',\'localtime\')',
        (nid, member, scheme_id, status))


def _syn_feedback_notify(nid: int, member: str, owner: str, accept: bool):
    """T-235（2026-11-25 用户需求3）：邀请裁决的**发起人反馈通知** ——
    成员接受/拒绝邀请后，向发起人发站内消息（接受=已加入其方案并生效）。"""
    node = _org_node(nid)
    dname = node['name'] if node else ('节点 %d' % nid)
    iid = dbq('SELECT scheme_id FROM syn_config_invite WHERE dept_node_id=? AND member=? AND owner=? '
              'ORDER BY id DESC LIMIT 1', (nid, member, owner))
    sname = ''
    if iid and iid[0]['scheme_id']:
        s = dbq('SELECT name FROM syn_scheme WHERE id=?', (iid[0]['scheme_id'],))
        sname = s[0]['name'] if s else ''
    verb = '已接受' if accept else '已拒绝'
    tail = ('，方案「%s」已对其生效' % sname) if (accept and sname) else \
           ('（方案：%s）' % sname if sname else '')
    content = ('「%s」综合看板：%s %s您发出的追加邀请%s') % (
        dname, _member_display_name(member) or member, verb, tail)
    dbe('INSERT INTO messages (receiver, sender, card_id, kind, content) VALUES (?,?,?,?,?)',
        (owner, member, '', 'system', content))


@app.put('/api/syn-config/{nid}')
def save_syn_config(nid: int, req: SynConfigReq, username: str = Depends(require_auth),
                    request: Request = None):
    """T-211/T-233/T-245 保存综合看板配置。权限：**默认可见人员**（追加人员 403）。

    T-233/T-248 多方案：req.schemes 非空 → 按 `id` **原地更新**（无 id 才新建；
    本次未出现的方案删除）。**不整体重建** —— 否则方案 id 漂移，其他发起人邀请来的
    成员接收行会变孤儿（2026-11-26 用户现象：两位发起人邀请同一人只剩一个方案）。
    req.schemes 为空（旧版字段）→ 编辑第一份方案（无方案 → 新建「默认方案」），
    其余方案保持不动。校验规则：
      ① 方案名唯一（同一配置人同架构内）；
      ② 每个方案：追加人员 ⊆ 子树成员候选、板块白名单 ⊆ 作用域看板（防越权；
         T-244 起中心节点的作用域不含其下部门）；
      ③ **冲突校验：同一配置人名下，同一追加人员只能适配一个方案**（防止同一人
         被两份不同白名单「适配」导致归属歧义）。
    T-245：**取消方案的默认设置**（原「外部显示方案」/display_index）—— 进综合看板
    一律经方案选择弹窗挑"适用方案"，落 syn_scheme_member；保存不再标记任何默认，
    `is_display` 列保留但统一写 0（历史值不再被读取）。
    """
    node = _org_node(nid)
    if not node or node['node_type'] not in ('dept', 'center'):
        raise HTTPException(404, '部门架构不存在')
    if nid not in _syn_default_depts(username):
        raise HTTPException(403, '只有部门长/总经理/中心负责人/管理员/超管可以配置综合看板')
    cand = {c['account'] for c in _syn_subtree_member_candidates(nid)}
    allowed_boards = _syn_scope_board_ids(nid)   # T-244：中心作用域不含部门节点

    def _check_members(mems, sname):
        bad = [x for x in mems if x not in cand]
        if bad:
            raise HTTPException(400, '方案「%s」追加人员不在本架构之下：%s'
                                % (sname, '、'.join(_member_display_name(x) or x for x in bad)))

    def _check_cols(cols, sname):
        bad_cols = [x for x in cols if x.split('::')[0] not in allowed_boards]
        if bad_cols:
            raise HTTPException(400, '方案「%s」板块不属于本架构：%s' % (sname, '、'.join(bad_cols)))

    invited = 0
    if req.schemes:
        # ── T-233 多方案整体替换 ──
        schemes = []
        for i, s in enumerate(req.schemes):
            schemes.append({'id': int(getattr(s, 'id', 0) or 0),
                            'name': (s.name or '').strip() or ('方案%d' % (i + 1)),
                            'cols': [x.strip() for x in (s.columns or '').split(',') if x.strip()],
                            'mems': [x.strip() for x in (s.extra_members or '').split(',') if x.strip()]})
        names = [s['name'] for s in schemes]
        dup = sorted({n for n in names if names.count(n) > 1})
        if dup:
            raise HTTPException(400, '方案名重复：%s（同一配置人名下方案名不可重复）' % '、'.join(dup))
        for s in schemes:
            _check_members(s['mems'], s['name'])
            _check_cols(s['cols'], s['name'])
        # ③ 冲突校验：同一配置人名下，同一追加人员只能适配一个方案
        seen = {}
        for s in schemes:
            for m in s['mems']:
                if m in seen and seen[m] != s['name']:
                    raise HTTPException(400, '追加人员「%s」同时出现在方案「%s」和「%s」中：'
                                             '同一配置人名下，同一追加人员只能适配一个方案'
                                             % (_member_display_name(m) or m, seen[m], s['name']))
                seen[m] = s['name']
        # T-245：默认设置取消 —— 不再挑"显示方案"，is_display 统一写 0（列保留兼容）
        old_rows = dbq('SELECT extra_members FROM syn_scheme WHERE dept_node_id=? AND owner=?',
                       (nid, username))
        old_extra = set()
        for r in old_rows:
            old_extra |= {x.strip() for x in (r['extra_members'] or '').split(',') if x.strip()}
        new_extra = {m for s in schemes for m in s['mems']}
        # T-248（2026-11-26 用户需求）：**不再 DELETE+重建** —— 方案 id 一旦漂移，
        # 其他发起人邀请来的成员的接收行（syn_scheme_member）与邀请（syn_config_invite）
        # 就指向已删方案 → 选择弹窗里"只剩一个方案"。现在按 id 原地更新：
        #   带 id 且属于本人 → UPDATE；无 id → INSERT；本配置人名下未出现的 → 删除并清理。
        own_rows = dbq('SELECT id, name, extra_members FROM syn_scheme '
                       'WHERE dept_node_id=? AND owner=?', (nid, username))
        own_ids = {r['id'] for r in own_rows}
        # T-249：改名前快照（旧名 + 旧成员），用于判断"改名"并只通知老成员
        old_meta = {r['id']: {'name': r['name'] or '',
                              'mems': {x.strip() for x in (r['extra_members'] or '').split(',')
                                       if x.strip()}}
                    for r in own_rows}
        rename_events = []          # [(sid, 旧名, 新名)]
        sid_by_idx, keep_ids, used_ids = [], set(), set()
        for i, s in enumerate(schemes):
            sid = s['id'] if s['id'] in own_ids else 0
            if not sid:
                # 旧前端/未带 id：先按**同名**复用已有方案，避免触发
                # UNIQUE(dept,owner,name) 而 500（也保证老前端改内容不换 id）
                cand = [r['id'] for r in own_rows
                        if r['name'] == s['name'] and r['id'] not in used_ids]
                sid = cand[0] if cand else 0
            if sid:
                _old = old_meta.get(sid) or {}
                if _old.get('name') and _old['name'] != s['name']:
                    rename_events.append((sid, _old['name'], s['name']))
                dbe('UPDATE syn_scheme SET name=?, columns=?, extra_members=?, is_display=0, '
                    "updated_at=datetime('now','localtime') WHERE id=?",
                    (s['name'], ','.join(s['cols']), ','.join(s['mems']), sid))
            else:
                cur = dbe('INSERT INTO syn_scheme (dept_node_id, owner, name, columns, extra_members, '
                          "is_display, updated_at) VALUES (?,?,?,?,?,0,datetime('now','localtime'))",
                          (nid, username, s['name'], ','.join(s['cols']), ','.join(s['mems'])))
                sid = cur.lastrowid
            keep_ids.add(sid)
            used_ids.add(sid)
            sid_by_idx.append(sid)
        for gid in sorted(own_ids - keep_ids):
            # 方案被删除：接收行一并清理；邀请保留但断开方案引用（历史可查）
            dbe('DELETE FROM syn_scheme_member WHERE dept_node_id=? AND scheme_id=?', (nid, gid))
            dbe('UPDATE syn_config_invite SET scheme_id=NULL WHERE dept_node_id=? AND scheme_id=?',
                (nid, gid))
            dbe('DELETE FROM syn_scheme WHERE id=?', (gid,))
        # 兼容旧前端（不带 id）：老方案被重建后 id 变了 —— 按方案名把接收态重挂回新方案
        for r in dbq("""SELECT sm.username, sm.status, s.name, sm.scheme_id FROM syn_scheme_member sm
                        LEFT JOIN syn_scheme s ON s.id=sm.scheme_id
                        WHERE sm.dept_node_id=? AND s.id IS NULL""", (nid,)):
            new = dbq('SELECT id FROM syn_scheme WHERE dept_node_id=? AND owner=? AND name=?',
                      (nid, username, r['name']))
            if new:
                dbe('INSERT INTO syn_scheme_member (dept_node_id, username, scheme_id, status) '
                    'VALUES (?,?,?,?) ON CONFLICT(dept_node_id, username, scheme_id) '
                    'DO UPDATE SET status=excluded.status, updated_at=datetime(\'now\',\'localtime\')',
                    (nid, r['username'], new[0]['id'], r['status']))
        # T-249：方案改名 → 单站内通知（只通知改名前的成员、且仍在该方案里的）
        renamed_notified = 0
        for sid, old_name, new_name in rename_events:
            cur_mems = {x.strip() for x in
                        (dbq('SELECT extra_members FROM syn_scheme WHERE id=?', (sid,))[0]['extra_members']
                         or '').split(',') if x.strip()}
            for m in sorted((old_meta.get(sid) or {}).get('mems', set()) & cur_mems):
                _syn_rename_notify(nid, m, username, old_name, new_name)
                renamed_notified += 1
        idx_of = {}
        for i, s in enumerate(schemes):
            for m in s['mems']:
                idx_of.setdefault(m, i)      # 校验后全局唯一，取第一个（=唯一）
        invited = _syn_save_member_mapping(
            nid, username, old_extra, new_extra,
            (lambda m: sid_by_idx[idx_of[m]]) if new_extra - old_extra else None)
        audit_log(username, client_ip(request), 'update', f'综合看板配置 {node["name"]}',
                  f'综合看板配置：{node["name"]}（{len(schemes)} 个方案'
                  f'，追加人员 {len(new_extra)} 人'
                  + ('，新发邀请 %d 份' % invited if invited else '')
                  + ('，改名通知 %d 人' % renamed_notified if renamed_notified else '') + '）', 'success')
        return {'ok': True, 'invited': invited, 'schemes': len(schemes),
                'renamed': len(rename_events), 'renamed_notified': renamed_notified}
    # ── 旧版单配置（兼容 t211 回归与既有前端语义）：编辑**第一份方案** ──
    # T-245：不再有"显示方案"，缺省目标 = 该配置人第一份方案（按建立顺序）
    extra = [x.strip() for x in (req.extra_members or '').split(',') if x.strip()]
    cols = [x.strip() for x in (req.columns or '').split(',') if x.strip()]
    rows = dbq('SELECT * FROM syn_scheme WHERE dept_node_id=? AND owner=? ORDER BY id', (nid, username))
    if rows:
        tgt = rows[0]
        _check_members(extra, tgt['name'] or '默认方案')
        _check_cols(cols, tgt['name'] or '默认方案')
        old_extra = {x.strip() for x in (tgt['extra_members'] or '').split(',') if x.strip()}
        dbe('UPDATE syn_scheme SET columns=?, extra_members=?, updated_at=datetime(\'now\',\'localtime\') '
            'WHERE id=?', (','.join(cols), ','.join(extra), tgt['id']))
        sid = tgt['id']
    else:
        _check_members(extra, '默认方案')
        _check_cols(cols, '默认方案')
        old_extra = set()
        dbe('INSERT INTO syn_scheme (dept_node_id, owner, name, columns, extra_members, is_display, '
            "updated_at) VALUES (?,?,?,?,?,0,datetime('now','localtime'))",
            (nid, username, '默认方案', ','.join(cols), ','.join(extra)))
        sid = dbq('SELECT id FROM syn_scheme WHERE dept_node_id=? AND owner=? AND name=?',
                  (nid, username, '默认方案'))[0]['id']
    new_extra = set(extra)
    invited = _syn_save_member_mapping(nid, username, old_extra, new_extra,
                                       (lambda m: sid) if new_extra - old_extra else None)
    audit_log(username, client_ip(request), 'update', f'综合看板配置 {node["name"]}',
              f'综合看板配置：{node["name"]}（看板白名单 {len(cols)} 项，追加人员 {len(extra)} 人'
              + ('，新发邀请 %d 份' % invited if invited else '') + '）', 'success')
    return {'ok': True, 'invited': invited}


def _syn_invite_notify(nid: int, member: str, owner: str):
    """T-225：邀请通知（站内消息，收件人=成员账号）。T-233：文案带目标方案名。"""
    node = _org_node(nid)
    dname = node['name'] if node else ('节点 %d' % nid)
    inv = dbq('SELECT scheme_id FROM syn_config_invite WHERE dept_node_id=? AND member=? AND owner=? '
              "AND status='pending' ORDER BY id DESC LIMIT 1", (nid, member, owner))
    sname = ''
    if inv and inv[0]['scheme_id']:
        s = dbq('SELECT name FROM syn_scheme WHERE id=?', (inv[0]['scheme_id'],))
        sname = '（方案：%s）' % s[0]['name'] if s else ''
    content = ('「%s」综合看板：%s 邀请您作为追加人员%s（多位发起人已选择您），'
               '请前往【综合看板】处理邀请') % (dname, _member_display_name(owner) or owner, sname)
    dbe('INSERT INTO messages (receiver, sender, card_id, kind, content) VALUES (?,?,?,?,?)',
        (member, owner, '', 'system', content))


def _syn_rename_notify(nid: int, member: str, owner: str, old_name: str, new_name: str):
    """T-249（2026-11-26 用户需求）：**方案改名 → 单向通知追加人员**。

    单向 = 只发站内消息告知，成员无需确认/操作；只通知改名**之前**就在该方案里的成员
    （本次新加入的成员由邀请通知覆盖，不重复打扰）。"""
    node = _org_node(nid)
    dname = node['name'] if node else ('节点 %d' % nid)
    content = ('「%s」综合看板：%s 把方案「%s」改名为「%s」，'
               '您接收的方案名称已同步更新（无需操作）') % (
        dname, _syn_owner_display(owner), old_name or '（未命名）', new_name)
    dbe('INSERT INTO messages (receiver, sender, card_id, kind, content) VALUES (?,?,?,?,?)',
        (member, owner, '', 'system', content))


@app.get('/api/syn-invites')
def syn_invite_list(username: str = Depends(require_auth)):
    """T-225：本人的待处理邀请清单（成员自行确认/拒绝）。T-233：附带目标方案名。"""
    rows = dbq("""SELECT i.id, i.dept_node_id, i.owner, i.created_at, i.scheme_id,
                  n.name AS dept_name
                  FROM syn_config_invite i JOIN org_nodes n ON n.id=i.dept_node_id
                  WHERE i.member=? AND i.status=? ORDER BY i.id DESC""", (username, 'pending'))
    out = []
    for r in rows:
        d = dict(r)
        d['owner_name'] = _syn_owner_display(r['owner'])
        sname = ''
        if r['scheme_id']:
            s = dbq('SELECT name FROM syn_scheme WHERE id=?', (r['scheme_id'],))
            sname = s[0]['name'] if s else ''
        if not sname:   # 旧邀请/方案已删 → 发起人的第一份方案（T-245：无默认设置）
            s = dbq('SELECT name FROM syn_scheme WHERE dept_node_id=? AND owner=? '
                    'ORDER BY id LIMIT 1', (r['dept_node_id'], r['owner']))
            sname = s[0]['name'] if s else ''
        d['scheme_name'] = sname
        out.append(d)
    return {'invites': out}


class SynInviteDecideReq(BaseModel):
    accept: bool


@app.post('/api/syn-invites/{iid}/decide')
def syn_invite_decide(iid: int, req: SynInviteDecideReq, username: str = Depends(require_auth),
                      request: Request = None):
    """T-225：成员处理邀请。确认 → 加入该发起人的目标方案并登记接收态（生效）；
    拒绝 → 该发起人的综合看板结果中该成员保持为空（从其追加清单移除）。
    T-235（2026-11-25 用户需求1/3）：①确认**不再驱逐原归属发起人的方案** ——
    用户可同时接收多个发起人的方案（选择弹窗里自行取舍）；②无论接受或拒绝，
    均向**发起人**发送反馈通知。"""
    rows = dbq('SELECT * FROM syn_config_invite WHERE id=?', (iid,))
    if not rows or rows[0]['member'] != username:
        raise HTTPException(404, '邀请不存在')
    inv = rows[0]
    if inv['status'] != 'pending':
        raise HTTPException(400, '该邀请已处理')
    _sid = inv['scheme_id'] if 'scheme_id' in inv.keys() else None
    if req.accept:
        dbe("UPDATE syn_config_invite SET status='confirmed', decided_at=datetime('now','localtime') WHERE id=?",
            (iid,))
        dbe('INSERT INTO syn_config_member (dept_node_id, member, owner) VALUES (?,?,?) '
            'ON CONFLICT(dept_node_id, member) DO UPDATE SET owner=excluded.owner',
            (inv['dept_node_id'], inv['member'], inv['owner']))
        # T-233：成员加入邀请记录的目标方案（缺省/方案已删 → 发起人的外部显示方案）
        _syn_scheme_admit(inv['dept_node_id'], inv['owner'], inv['member'], _sid)
        # T-235：登记用户的方案接收态（#129b 用户口径：接受≠适用——
        # accepted=已接受未勾选，须在选择弹窗勾选并「确定」后才进入综合视图；
        # 主动退出才是 exited。accepted 也显示综合看板按钮，否则无法进弹窗勾选）
        _syn_scheme_receive(inv['dept_node_id'], inv['member'], _sid, 'accepted')
        audit_log(username, client_ip(request), 'update', '综合看板邀请',
                  '确认追加邀请（部门 %d，发起人 %s）' % (inv['dept_node_id'], inv['owner']), 'success')
        _syn_feedback_notify(inv['dept_node_id'], username, inv['owner'], True)
    else:
        dbe("UPDATE syn_config_invite SET status='rejected', decided_at=datetime('now','localtime') WHERE id=?",
            (iid,))
        # 发起人的全部方案移除该成员 → 其综合看板结果中该成员保持为空（不可确认选择）
        _syn_scheme_expel(inv['dept_node_id'], inv['owner'], inv['member'])
        audit_log(username, client_ip(request), 'update', '综合看板邀请',
                  '拒绝追加邀请（部门 %d，发起人 %s）' % (inv['dept_node_id'], inv['owner']), 'success')
        _syn_feedback_notify(inv['dept_node_id'], username, inv['owner'], False)
    return {'ok': True}


def _clerk_nodes(username):
    """我担任文书（部门文书 / 中心文书）的架构节点集合。"""
    return {int(r['node_id']) for r in dbq(
        """SELECT a.node_id FROM org_appointments a JOIN team_members m ON m.id=a.member_id
           WHERE m.account=? AND a.role_key IN ('dept_clerk','center_clerk')""", (username,))}


def _clerk_view_row(nid):
    """T-267i295（用户 2026-12-10）：【文书版面】配置行（一个架构最多一条）。"""
    r = dbq('SELECT dept_node_id, clerk, role_key, created_at FROM syn_clerk_view WHERE dept_node_id=?',
            (int(nid),))
    return dict(r[0]) if r else None


def _clerk_view_enabled_by(username, nid):
    row = _clerk_view_row(nid)
    return bool(row and (row.get('clerk') or '') == username)


def _clerk_view_scope_boards(nid):
    """【文书版面】的看板范围 = **完整子树**（中心含其下各部门，部门含其下小组）。

    与综合配置的 `_syn_scope_board_ids`（T-244：中心不含部门）不同 —— 文书版面
    的语义是「全量查看本架构内容」，中心文书要看得到下属部门的东西。
    """
    node = _org_node(int(nid))
    if not node:
        return set()
    out = set(_syn_scope_board_ids(int(nid)))
    if node.get('node_type') == 'center':
        for d in dbq("SELECT id FROM org_nodes WHERE parent_id=? AND node_type='dept' AND IFNULL(deleted,0)=0",
                     (int(nid),)):
            out |= set(_syn_scope_board_ids(int(d['id'])))
    return out


def _clerk_view_grant_nodes(username, include_self=False):
    """当前用户因【文书版面】获得的**额外可见架构**：

    · 部门文书启用 → 该部门长（dept_head@该部门）获得该部门全量可见；
    · 中心文书启用 → 总经理（gm）获得该中心全量可见；
    · 启用人文书本人 → **仅在综合看板（文书版面）内生效**（include_self=True），
      普通工作台不放大 —— 用户 2026-12-10：「文书对看板的可见应收束到综合看板」。
    返回节点 id 集合；**只增不减**（调用方做并集）。
    """
    out = set()
    for r in dbq('SELECT dept_node_id, clerk, role_key FROM syn_clerk_view'):
        nid = int(r['dept_node_id'])
        if (r['clerk'] or '') == username:
            if include_self:
                out.add(nid)
            continue
        if r['role_key'] == 'dept_clerk':
            if _wk_appt_on(nid, 'dept_head') and _wk_appt_on(nid, 'dept_head')['account'] == username:
                out.add(nid)
        elif r['role_key'] == 'center_clerk':
            if _is_gm(username):
                out.add(nid)
    return out


def _is_gm(username):
    r = dbq("""SELECT 1 FROM org_appointments a JOIN team_members m ON m.id=a.member_id
               WHERE m.account=? AND a.role_key='gm' LIMIT 1""", (username,))
    return bool(r)


def _syn_my_schemes_payload(dept_node_id: int, username: str):
    """T-235/T-237：**单个架构**的方案选择清单（GET 主体；T-212 多架构复用）。

    清单 = 已接收方案（syn_scheme_member 行 ∪ 旧归属路径中包含本人的方案）
    ∪ **自己提交的方案**（T-237 用户需求1：owner=本人，self=True）。
    status：active=适用（综合视图按其白名单并集）/ exited=已退出（不参与视图，
    可重新选择）。T-245：默认/外部显示方案概念取消 —— 自建方案**无接收行时一律
    exited**（不再有"默认适用"那份，进综合看板必须自己勾选）。
    """
    node = _org_node(dept_node_id)
    if not node or node['node_type'] not in ('dept', 'center'):
        raise HTTPException(404, '部门架构不存在')
    dedit = _syn_default_depts(username)
    if (dept_node_id not in dedit and dept_node_id not in _syn_extra_depts(username)
            and dept_node_id not in _clerk_nodes(username)):
        raise HTTPException(403, '你未被加入「%s」综合看板的接收名单' % node['name'])
    received = {}
    try:
        for r in dbq("""SELECT sm.scheme_id, sm.status, s.name, s.owner, s.columns
                        FROM syn_scheme_member sm JOIN syn_scheme s ON s.id=sm.scheme_id
                        WHERE sm.dept_node_id=? AND sm.username=? ORDER BY s.id""",
                     (dept_node_id, username)):
            received[r['scheme_id']] = {'id': r['scheme_id'], 'name': r['name'] or '',
                                        'owner': r['owner'], 'columns': r['columns'] or '',
                                        'status': r['status']}
    except Exception:
        pass
    # T-237：自己提交的方案一并入列；T-245：无接收行时**没有默认适用**（一律 exited）
    for r in dbq('SELECT id, name, columns FROM syn_scheme '
                 'WHERE dept_node_id=? AND owner=? ORDER BY id', (dept_node_id, username)):
        if r['id'] not in received:
            received[r['id']] = {'id': r['id'], 'name': r['name'] or '', 'owner': username,
                                 'columns': r['columns'] or '',
                                 'status': 'exited'}
    # T-248：历史数据自愈（**只影响展示、不写库**）—— 「已确认的邀请」+ 方案追加人员含本人，
    # 但接收行缺失（旧版保存会重建方案、id 漂移，接收行成了孤儿，2026-11-26 用户现象：
    # glh 与 admin 都邀请 wwn，选择弹窗只剩一个）。这里按邀请记录补回清单。
    _confirmed_owners = {r['owner'] for r in dbq(
        "SELECT DISTINCT owner FROM syn_config_invite WHERE dept_node_id=? AND member=? "
        "AND status='confirmed'", (dept_node_id, username))}
    if _confirmed_owners:
        for r in dbq('SELECT id, name, owner, columns, extra_members FROM syn_scheme '
                     'WHERE dept_node_id=?', (dept_node_id,)):
            if r['id'] in received or r['owner'] == username or r['owner'] not in _confirmed_owners:
                continue
            if username in {x.strip() for x in (r['extra_members'] or '').split(',') if x.strip()}:
                received[r['id']] = {'id': r['id'], 'name': r['name'] or '', 'owner': r['owner'],
                                     'columns': r['columns'] or '', 'status': 'accepted'}
    if not received:
        # 旧归属兼容：syn_config_member 归属的配置人名下包含本人的方案
        m = dbq('SELECT owner FROM syn_config_member WHERE dept_node_id=? AND member=?',
                (dept_node_id, username))
        if m:
            for r in dbq('SELECT id, name, columns, extra_members FROM syn_scheme '
                         'WHERE dept_node_id=? AND owner=? ORDER BY id', (dept_node_id, m[0]['owner'])):
                if username in {x.strip() for x in (r['extra_members'] or '').split(',') if x.strip()}:
                    received[r['id']] = {'id': r['id'], 'name': r['name'] or '',
                                         'owner': m[0]['owner'], 'columns': r['columns'] or '',
                                         'status': 'active'}
    out = []
    for s in received.values():
        out.append({'id': s['id'], 'name': s['name'],
                    'owner': s['owner'],
                    'owner_name': _syn_owner_display(s['owner']),
                    'self': s['owner'] == username,          # T-237：我提交的方案
                    'cols_count': len([x for x in s['columns'].split(',') if x]),
                    'status': s['status']})
    out.sort(key=lambda x: x['id'])
    # T-267i295（用户 2026-12-10）：【文书版面】—— 仅本架构的文书可启用；与其他方案互斥
    _cv_row = _clerk_view_row(dept_node_id)
    _my_clerk_rk = ''
    if _wk_appt_on(dept_node_id, 'dept_clerk') and _wk_appt_on(dept_node_id, 'dept_clerk')['account'] == username:
        _my_clerk_rk = 'dept_clerk'
    elif _wk_appt_on(dept_node_id, 'center_clerk') and _wk_appt_on(dept_node_id, 'center_clerk')['account'] == username:
        _my_clerk_rk = 'center_clerk'
    _grantee = ''
    if _cv_row:
        if _cv_row['role_key'] == 'dept_clerk':
            _dh = _wk_appt_on(dept_node_id, 'dept_head')
            _grantee = ('部门长 ' + _dh['name']) if _dh else '部门长'
        else:
            _grantee = '总经理'
    return {'dept_node_id': dept_node_id, 'dept_name': node['name'],
            'can_edit': dept_node_id in dedit, 'schemes': out,
            'clerk_view': {'can': bool(_my_clerk_rk), 'role_key': _my_clerk_rk,
                           'enabled': bool(_cv_row and _cv_row['clerk'] == username),
                           'owner': (_cv_row['clerk'] if _cv_row else ''),
                           'grantee': _grantee}}


@app.get('/api/syn-my-schemes')
def syn_my_schemes(dept_node_id: int = None, username: str = Depends(require_auth)):
    """T-212（2026-11-26 用户需求）：方案选择清单。

    - 带 `dept_node_id`：只返回该架构（旧口径，保持兼容）；
    - **不带**：一次返回该用户在**全部可选架构**下的清单 `{items:[...]}` ——
      综合看板入口不再要求先选架构，弹窗直接按架构分组展示、各架构独立单选。
    """
    if dept_node_id:
        return _syn_my_schemes_payload(dept_node_id, username)
    allowed = sorted(set(_syn_default_depts(username)) | set(_syn_extra_depts(username))
                     | set(_clerk_nodes(username)))   # T-267i295：文书默认具备【文书版面】
    items = []
    for nid in allowed:
        try:
            items.append(_syn_my_schemes_payload(nid, username))
        except HTTPException:
            continue
    return {'items': items}


class ClerkViewReq(BaseModel):
    dept_node_id: int = 0
    enabled: int = 0


@app.post('/api/syn/clerk-view')
def syn_clerk_view_set(req: ClerkViewReq, username: str = Depends(require_auth), request: Request = None):
    """T-267i295（用户 2026-12-10）：启用 / 关闭【文书版面】。

    · 只有本架构的文书（部门文书 / 中心文书）可开关；
    · **与其他方案互斥**：启用 → 本人该架构下所有已接收方案置 exited；
      关闭 → 不影响方案（可再选）。
    · 权限同步只做**并集**：部门文书 → 部门长全量可见；中心文书 → 总经理全量可见；
      文书本人同样全量可见。不覆盖、不降低、不移除任何既有权限。
    """
    nid = int(req.dept_node_id or 0)
    node = _org_node(nid)
    if not node or node['node_type'] not in ('dept', 'center'):
        raise HTTPException(404, '部门架构不存在')
    rk = ''
    if _wk_appt_on(nid, 'dept_clerk') and _wk_appt_on(nid, 'dept_clerk')['account'] == username:
        rk = 'dept_clerk'
    elif _wk_appt_on(nid, 'center_clerk') and _wk_appt_on(nid, 'center_clerk')['account'] == username:
        rk = 'center_clerk'
    if not rk:
        raise HTTPException(403, '只有「%s」的文书才能启用文书版面' % node['name'])
    if int(req.enabled or 0):
        dbe('INSERT INTO syn_clerk_view(dept_node_id, clerk, role_key, created_at) VALUES (?,?,?,?) '
            'ON CONFLICT(dept_node_id) DO UPDATE SET clerk=excluded.clerk, role_key=excluded.role_key, '
            'created_at=excluded.created_at', (nid, username, rk, _wk_now()))
        # 互斥：同架构下的普通方案全部退出（不删除方案本身，只退出适用）
        dbe("UPDATE syn_scheme_member SET status='exited', updated_at=? WHERE dept_node_id=? AND username=?",
            (_wk_now(), nid, username))
        audit_log(username, client_ip(request), 'update', '综合看板方案选择',
                  '启用【文书版面】（%s）' % node['name'], 'success')
    else:
        dbe('DELETE FROM syn_clerk_view WHERE dept_node_id=?', (nid,))
        audit_log(username, client_ip(request), 'update', '综合看板方案选择',
                  '关闭【文书版面】（%s）' % node['name'], 'success')
    return {'ok': True, 'enabled': int(req.enabled or 0)}


class SynMySchemesReq(BaseModel):
    scheme_ids: List[int] = []   # 勾选适用的方案（其余已接收方案 → exited）


@app.post('/api/syn-my-schemes/{nid}')
def syn_my_schemes_select(nid: int, req: SynMySchemesReq, username: str = Depends(require_auth),
                          request: Request = None):
    """T-235/T-237：保存用户的方案选择/退出 —— 勾选的方案 status='active'（适用），
    其余已接收方案 status='exited'（退出，可随时重新勾选）。
    #129c 方案单选：同一时间只能适用一个方案（多个入选收敛为第一个）。
    T-237：自己提交的方案同样参与选择（mine 含 owner=本人的方案）。"""
    node = _org_node(nid)
    if not node or node['node_type'] not in ('dept', 'center'):
        raise HTTPException(404, '部门架构不存在')
    if (nid not in _syn_default_depts(username) and nid not in _syn_extra_depts(username)
            and nid not in _clerk_nodes(username)):
        raise HTTPException(403, '你未被加入「%s」综合看板的接收名单' % node['name'])
    mine = {r['scheme_id'] for r in
            dbq('SELECT scheme_id FROM syn_scheme_member WHERE dept_node_id=? AND username=?',
                (nid, username))}
    for r in dbq('SELECT id FROM syn_scheme WHERE dept_node_id=? AND owner=?', (nid, username)):
        mine.add(r['id'])   # T-237：自建方案参与选择
    if not mine:
        # 旧归属兼容路径：先按包含本人的方案落登记行，再应用本次选择
        m = dbq('SELECT owner FROM syn_config_member WHERE dept_node_id=? AND member=?', (nid, username))
        if m:
            for r in dbq('SELECT id FROM syn_scheme WHERE dept_node_id=? AND owner=?',
                         (nid, m[0]['owner'])):
                mine.add(r['id'])
    want_list = [x for x in (req.scheme_ids or []) if x in mine]
    if len(want_list) > 1:   # #129c 方案单选：多个入选时仅保留第一个（前端单选兜底）
        want_list = want_list[:1]
    want = set(want_list)
    for sid in mine:
        _syn_scheme_receive(nid, username, sid, 'active' if sid in want else 'exited')
    # T-267i295：选了普通方案 → 本人的【文书版面】自动关闭（互斥的另一半）
    if want and _clerk_view_enabled_by(username, nid):
        dbe('DELETE FROM syn_clerk_view WHERE dept_node_id=? AND clerk=?', (nid, username))
    audit_log(username, client_ip(request), 'update', '综合看板方案选择',
              '选择适用方案（架构 %s：%d/%d 个方案适用）' % (node['name'], len(want), len(mine)), 'success')
    return {'ok': True, 'active': len(want), 'received': len(mine)}


@app.get('/api/syn-boards')
def syn_boards(dept_node_id: int = None, dept_node_ids: str = '',
               username: str = Depends(require_auth)):
    """T-211 综合模式数据 + T-226 多架构累加。

    dept_node_ids = 逗号分隔多节点（新）：各节点按该用户**适用配置**各自过滤后
    取**并集**聚合 —— 每架构：白名单非空 → 只含白名单板块；空白名单 → 该架构
    作用域内全部看板且不受白名单列限制（free_boards 下发，前端据此放行全部板块列）。
    作用域见 _syn_scope_board_ids（T-244：中心节点不含其下部门）。
    T-229：追加成员同步**邀请人配置内看板**的可见权（可见即可评论保持）。
    """
    raw = (dept_node_ids or '').strip() or (str(dept_node_id) if dept_node_id else '')
    nids = []
    for x in raw.split(','):
        x = x.strip()
        if not x:
            continue
        try:
            nids.append(int(x))
        except ValueError:
            raise HTTPException(400, '非法的部门节点：%s' % x[:20])
    if not nids:
        raise HTTPException(400, '未指定部门节点')
    dedit = _syn_default_depts(username)
    dextra = _syn_extra_depts(username)
    names, agg = [], {}
    whitelist, free_boards = set(), set()
    agg_dept = {}
    for nid in nids:
        node = _org_node(nid)
        if not node or node['node_type'] not in ('dept', 'center'):
            raise HTTPException(404, '部门架构不存在：%d' % nid)
        # T-267i295：启用了【文书版面】的文书本人 → 可进入本架构综合视图，且**全量**（空白名单）
        _cv_mine = _clerk_view_enabled_by(username, nid)
        if nid not in dedit and nid not in dextra and not _cv_mine:
            raise HTTPException(403, '你无权查看「%s」的综合看板' % node['name'])
        names.append(node['name'])
        if _cv_mine:
            use = _clerk_view_scope_boards(nid)
            use = {b for b in use if dbq('SELECT 1 FROM boards WHERE board_id=? AND IFNULL(archived,0)=0', (b,))}
            free_boards |= use
            # T-267i305（用户 2026-12-10「中心文书的综合看板应该全部架构都有」）：
            #   每块看板按**它自己归属的架构**打标签（board_config.dept_node_id），
            #   否则全部挂在中心名下 → 架构带只剩一个节点。
            _nmap_all = {r['id']: r['name'] for r in dbq('SELECT id, name FROM org_nodes')}
            _bdept = {r['board_id']: r['dept_node_id'] for r in dbq('SELECT board_id, dept_node_id FROM board_config')}
            for b in use:
                agg[b] = True
                agg_dept[b] = _nmap_all.get(_bdept.get(b) or 0) or node['name']
            continue
        cfg = _syn_cfg_for(username, nid)
        owner = cfg['owner'] or username
        # T-229：看板清单以**配置人可见口径**为准（追加成员同步邀请人配置内看板的可见权）
        ob, _oc = user_allowed(owner)
        subtree = _syn_scope_board_ids(nid)    # T-244：中心不含部门节点的看板
        use = subtree
        if ob is not None:
            use = use & ob                     # 只列配置人自己能看到的看板
        # T-244：历史白名单里落在**作用域外**的板块先剔除；剔空 → 视为「本作用域全部看板」，
        # 与配置弹窗装载时的裁剪口径一致（否则中心旧配置会让综合看板直接空掉）
        wl = [x for x in cfg['columns'].split(',') if x and x.split('::')[0] in use]
        if wl:
            wl_boards = {x.split('::')[0] for x in wl}
            use = use & wl_boards
            whitelist |= set(wl)
        else:
            free_boards |= use                 # 空白名单 = 该架构全部看板，列不受限
        for b in use:
            agg[b] = True
            agg_dept[b] = node['name']
    rows = dbq('SELECT b.board_id, b.board_name FROM boards b WHERE b.archived=0')
    out = []
    for r in rows:
        if r['board_id'] not in agg:
            continue
        out.append({'board_id': r['board_id'], 'board_name': r['board_name'],
                    'dept': agg_dept.get(r['board_id'], '')})
    return {'dept_name': ' + '.join(names), 'boards': out,
            'col_whitelist': sorted(whitelist),   # 各架构白名单并集（空 = 无架构限列）
            'free_boards': sorted(free_boards)}   # 空白名单架构的看板 → 前端放行全部板块列


def _arch_owner_nodes(username: str) -> set:
    """架构负责人节点集（2026-11-05 用户修订）：

    担任 **中心负责人(center_head) / 总经理(gm) / 部门长(dept_head)** 的节点及其全部后代。
    架构负责人对**管辖架构下的全部看板**拥有绑定权与查看权（不受「负责人/参与人」
    候选池限制）—— 部门长任命即自动成为对应架构的负责人，可查看/绑定
    其架构下绑定的所有看板。组长的窄口径（只能绑自己是负责人/参与人的看板）
    见 _binding_manager_nodes —— 两者互不覆盖，一人兼多岗时取并集。
    """
    rows = dbq("""SELECT a.node_id FROM org_appointments a
                  JOIN team_members m ON m.id=a.member_id
                  WHERE m.account=? AND a.role_key IN ('center_head','gm','dept_head')""",
               (username,))
    if not rows:
        return set()
    kids = defaultdict(list)
    for r in dbq('SELECT id, parent_id FROM org_nodes'):
        kids[r['parent_id']].append(r['id'])
    out, stack = set(), [r['node_id'] for r in rows]
    while stack:
        nid = stack.pop()
        if nid in out:
            continue
        out.add(nid)
        stack.extend(kids.get(nid, []))
    return out


def _node_add_scope(username: str) -> set:
    """可在其下新增子节点的节点集合（'+子节点' 按钮的可用范围，2026-11-05）。

    口径（与用户需求一致，三档角色）：
      · **超级管理员** → 全部节点（is_admin 走 require_admin 分支，此处不参与）。
      · **架构负责人**（中心负责人 / 总经理）→ 管辖架构下的所有节点
        （_arch_owner_nodes = 其负责节点 + 全部后代）。
      · **组长**（小组组长 / 部门长）→ 自己担任负责人的节点及其后代
        （_binding_manager_nodes = 其任命节点 + 全部后代）。
    ⚠️ 组长只能在自己**所在组**下新增；常规小组按层级规则不可再挂子节点，
       该能力由前端类型下拉（ORG_CHILD_RULES）与后端 _check_parent_ok 共同兜底。
    """
    if is_admin(username):
        return {r['id'] for r in dbq('SELECT id FROM org_nodes')}
    scope = set(_arch_owner_nodes(username)) | set(_binding_manager_nodes(username))
    return scope


def _check_add_parent(username: str, parent_id: int):
    """新增节点的上级合法性 + 权限判定（2026-11-05 用户需求）。

    · **无上级（parent_id=0）→ 仅超级管理员**：
      与「财务中心」同级别的顶层节点，只能通过「＋新增节点」入口新增
      （前端该按钮仅超管可见；此处服务端兜底）。
    · **有上级 → 该上级节点必须落在本人可新增范围内**：
      管理员=全部；架构负责人=管辖架构下；组长/部门长=自己管辖范围。
    """
    if is_admin(username):
        return
    if not parent_id:
        raise HTTPException(403, '新增与「财务中心」同级别的顶层节点，仅超级管理员可操作')
    if parent_id not in _node_add_scope(username):
        raise HTTPException(403, '你只能在自己管辖的节点下新增子节点')


def _org_node(node_id: int):
    rows = dbq('SELECT id, name, node_type, parent_id, wg_id, is_anchor, function'
               ' FROM org_nodes WHERE id=?', (node_id,))
    return dict(rows[0]) if rows else None

def _org_role_defs(node_type: str):
    """该节点类型可设的岗位清单 [{role_key, role_name, unique_slot}]"""
    return [dict(r) for r in dbq(
        'SELECT role_key, role_name, unique_slot FROM org_roles WHERE node_type=? ORDER BY sort, id',
        (node_type,))]

def _org_appointments_of(node_id: int):
    """节点的任职明细（含成员姓名与岗位显示名）"""
    rows = dbq('''SELECT a.id, a.node_id, a.member_id, a.role_key, a.is_primary,
                         m.name AS member_name, m.account,
                         COALESCE(r.role_name, a.role_key) AS role_name
                  FROM org_appointments a
                  JOIN team_members m ON m.id = a.member_id
                  LEFT JOIN org_nodes n ON n.id = a.node_id
                  LEFT JOIN org_roles r ON r.node_type = n.node_type AND r.role_key = a.role_key
                  WHERE a.node_id=? ORDER BY a.role_key, m.name''', (node_id,))
    out = []
    for r in rows:
        d = dict(r)
        d['is_primary'] = 1 if d.get('is_primary') else 0
        out.append(d)
    return out

def _org_node_descendants(node_id: int, rows=None):
    """返回 node_id 的全部后代 id 集合（不含自身）"""
    if rows is None:
        rows = [dict(r) for r in dbq('SELECT id, parent_id FROM org_nodes')]
    children = defaultdict(list)
    for r in rows:
        children[r['parent_id']].append(r['id'])
    out = set()
    stack = list(children.get(node_id, []))
    while stack:
        cur = stack.pop()
        if cur in out:
            continue
        out.add(cur)
        stack.extend(children.get(cur, []))
    return out

def _check_parent_ok(node_type: str, parent_id: int, self_id: int = 0):
    """层级完整性校验：
       1) 父节点类型必须在该节点类型的允许集合内（ORG_PARENT_RULES）
       2) 父节点必须存在
       3) 不能挂到自己的后代下（防环）
       4) center 全局唯一
    """
    if node_type not in ORG_TYPES:
        raise HTTPException(400, f'节点类型必须是 {"/".join(ORG_TYPES)} 之一')
    allowed = ORG_PARENT_RULES[node_type]
    # center 是顶级节点：parent_id 必须为 0
    if node_type == 'center':
        if parent_id:
            raise HTTPException(400, '中心是顶级节点，不能有上级')
    else:
        if not parent_id:
            hint = '、'.join(ORG_TYPE_NAMES[t] for t in sorted(allowed))
            raise HTTPException(400, f'{ORG_TYPE_NAMES[node_type]}必须挂在「{hint}」下')
        p = _org_node(parent_id)
        if not p:
            raise HTTPException(404, '上级节点不存在')
        if p['node_type'] not in allowed:
            can = '、'.join(ORG_TYPE_NAMES[t] for t in sorted(allowed))
            raise HTTPException(400, f'{ORG_TYPE_NAMES[node_type]}只能挂在「{can}」下，'
                                    f'「{p["name"]}」是{ORG_TYPE_NAMES.get(p["node_type"], p["node_type"])}')
        if self_id and parent_id == self_id:
            raise HTTPException(400, '上级节点不能是自身')
        if self_id:
            rows = [dict(r) for r in dbq('SELECT id, parent_id FROM org_nodes')]
            if parent_id in _org_node_descendants(self_id, rows):
                raise HTTPException(400, '上级节点不能是自己的下级（会造成层级环）')
    # center 全局唯一
    if node_type == 'center':
        others = dbq('SELECT id FROM org_nodes WHERE node_type=? AND id!=?', ('center', self_id or 0))
        if others:
            raise HTTPException(409, '中心节点全局只能有一个')

def _check_role_allowed(node_type: str, role_key: str):
    """岗位必须在该节点类型的岗位清单内"""
    defs = _org_role_defs(node_type)
    if not any(d['role_key'] == role_key for d in defs):
        names = '、'.join(d['role_name'] for d in defs) or '（未配置）'
        raise HTTPException(400, f'「{ORG_TYPE_NAMES.get(node_type, node_type)}」不可设置该岗位；'
                                f'可用岗位：{names}')

def _check_unique_slot(node_id: int, role_key: str, member_id: int, exclude_id: int = 0):
    """唯一槽位岗位校验（节点内至多一人），给出友好错误"""
    defs = _org_role_defs(_org_node(node_id)['node_type'])
    d = next((x for x in defs if x['role_key'] == role_key), None)
    if not d or not d['unique_slot']:
        return
    rows = dbq('SELECT a.id, m.name FROM org_appointments a JOIN team_members m ON m.id=a.member_id'
               ' WHERE a.node_id=? AND a.role_key=? AND a.member_id!=? AND a.id!=?',
               (node_id, role_key, member_id, exclude_id))
    if rows:
        raise HTTPException(409, f'「{d["role_name"]}」在一个节点内只能有一人，'
                                f'当前已由 {rows[0]["name"]} 担任')


# T-267i165（2026-12-05 用户口径）：每人只能隶属**一个常规小组**；专项小组不限。
# T-267i174（2026-12-07 用户澄清「kpl 既是内控组组长又是数字组组员，明显不符合」）：
#   「骨干、文书不在这个限制范围内」指的是**骨干/文书岗位本身不占小组名额**
#   （它们是中心/部门层岗位，见上面的 role_key 白名单），
#   **不是**「身兼骨干/文书的人可以跨多个常规小组」—— 原实现按「有骨干/文书任命即豁免」
#   导致 kpl（中心文书+部门文书）跨内控组/数字组未被拦截，特此收窄。
def _single_group_scope_error(member_id: int, node: dict, role_key: str,
                              exclude_appt_id: int = 0) -> str:
    """组员/组长的「一人一个常规小组」校验 → 错误文案（空=通过）。"""
    if (node or {}).get('node_type') != 'group':
        return ''                       # 部门/中心/专项小组不占常规组名额
    if role_key not in ('member', 'group_leader'):
        return ''                       # 骨干/文书等岗位不占组名额（岗位维度豁免）
    rows = dbq("""SELECT n.name AS name FROM org_appointments a
                  JOIN org_nodes n ON n.id=a.node_id
                  WHERE a.member_id=? AND a.node_id!=? AND a.id!=?
                    AND n.node_type='group' AND n.deleted=0
                    AND a.role_key IN ('member','group_leader') LIMIT 1""",
               (member_id, node['id'], exclude_appt_id or 0))
    if rows:
        return ('该成员已隶属常规小组「%s」；每人只能隶属一个常规小组'
                '（专项小组不限）' % rows[0]['name'])
    return ''


# T-267i184（用户 2026-12-07）：**流程角色互斥**（文书类除外）——
#   center_head / gm / dept_head / group_leader / member 五类流程岗位，同一人只能拥有一个；
#   中心文书 / 部门文书视为"文书类"，可与其他岗位共存（例如部门长兼部门文书）。
#   背景：lsy 既是成本组组长又被组名绑定算成组员 → 自己的下级列表里出现自己（自审风险）。
_WK_FLOW_ROLES = ('center_head', 'gm', 'dept_head', 'group_leader', 'member')


_WK_HIGH_ROLES = ('dept_head', 'center_head', 'gm')


def _role_exclusive_error(member_id: int, role_key: str, node_id: int = 0,
                          exclude_appt_id: int = 0) -> str:
    """流程岗位互斥校验 → 错误文案（空=通过）。

    例外（不视为"兼任"，放行并交由既有逻辑自动收敛）：
      · 同一小组内 组长 ⇄ 组员（_excl_same_node_appoint 自动切换，T-267i166）；
      · 升任 部门长 / 中心负责人 / 总经理 时的组长、组员任命（自动除名，T-267i175）。
    """
    rk = (role_key or '').strip()
    if rk not in _WK_FLOW_ROLES:
        return ''                       # 文书类/其他岗位不参与互斥
    # T-267i202（用户 2026-12-07）：**专项小组允许跨组兼职** ——
    #   专项小组（special）的组长/组员不参与流程岗位互斥：常规组组长可兼任专项组组员、
    #   反之亦然。只解除「组长/组员」之间的冲突；与部门长/中心负责人/总经理的冲突仍拦截
    #   （部门长另由 _dept_head_group_error 拦截）。
    _sp_target = False
    if node_id:
        _sp_target = ((_org_node(int(node_id)) or {}).get('node_type') == 'special')
    marks = ','.join('?' * len(_WK_FLOW_ROLES))
    rows = dbq(f"""SELECT n.name AS nname, a.role_key AS rk, a.node_id AS nid, a.id AS aid,
                          n.node_type AS ntype
                   FROM org_appointments a JOIN org_nodes n ON n.id=a.node_id
                   WHERE a.member_id=? AND IFNULL(n.deleted,0)=0 AND a.id!=?
                     AND a.role_key IN ({marks}) AND a.role_key<>? """,
               (member_id, exclude_appt_id or 0) + _WK_FLOW_ROLES + (rk,))
    for r in rows:
        # ⓪ 专项小组 = 跨组兼职：任一方是专项小组任命 → 组长/组员之间不算兼任冲突
        if ((_sp_target or r['ntype'] == 'special')
                and rk in ('group_leader', 'member')
                and r['rk'] in ('group_leader', 'member')):
            continue
        # ① 同组 组长 ⇄ 组员：自动切换（i166）
        if (rk in ('group_leader', 'member') and r['rk'] in ('group_leader', 'member')
                and node_id and int(r['nid'] or 0) == int(node_id)):
            continue
        # ② 升任高岗：其组长/组员任命会被自动移除（i175 同思路，扩展到中心负责人/总经理）
        if rk in _WK_HIGH_ROLES and r['rk'] in ('group_leader', 'member'):
            continue
        cur = _WEEKLY_ROLE_NAME.get(r['rk'], r['rk'])
        want = _WEEKLY_ROLE_NAME.get(rk, rk)
        return (f'流程岗位不得兼任（文书类除外）：该成员已是「{r["nname"]}」的{cur}，'
                f'不能再担任{want}')
    return ''


def _is_dept_head(member_id: int) -> bool:
    """是否部门长（任一有效部门节点上的 dept_head 任命）。"""
    return bool(dbq("SELECT 1 AS hit FROM org_appointments a JOIN org_nodes n ON n.id=a.node_id"
                    " WHERE a.member_id=? AND a.role_key='dept_head' AND n.deleted=0 LIMIT 1",
                    (member_id,)))


def _dept_head_group_error(member_id: int, node: dict, role_key: str) -> str:
    """T-267i175（2026-12-07 用户口径）：**部门长不能兼任组长/组员** → 错误文案（空=通过）。"""
    if role_key not in ('member', 'group_leader'):
        return ''                       # 只管小组的两个岗位
    if (node or {}).get('node_type') not in ('group', 'special'):
        return ''
    if _is_dept_head(member_id):
        return '该成员是部门长，部门长不能兼任组长或组员'
    return ''


def _excl_group_roles_for_dept_head(member_id: int) -> int:
    """当选部门长时，自动移除其全部组长/组员任命（静默；部门长岗位更高）。

    与「组长优先于组员」（_excl_same_node_appoint）同一套层级思路：
    高岗位确定后，低岗位自动除名，不弹提示。
    """
    rows = dbq("""SELECT a.id AS id FROM org_appointments a JOIN org_nodes n ON n.id=a.node_id
                  WHERE a.member_id=? AND n.node_type IN ('group','special') AND n.deleted=0
                    AND a.role_key IN ('member','group_leader')""", (member_id,))
    for r in rows:
        dbe('DELETE FROM org_appointments WHERE id=?', (r['id'],))
    return len(rows)


def _excl_same_node_appoint(node_id: int, member_id: int, role_key: str,
                            exclude_appt_id: int = 0) -> bool:
    """T-267i166：同一小组「组长 ⇄ 组员」互斥（与 负责人/参与人 同一套组件口径）。

    · 设组长：**自动删除**该成员在同组的组员任命（静默，无提示）；
    · 设组员：若该成员已是本组组长 → 不新增（返回 False，调用方按 noop 处理，组长优先）。
    返回 True = 可以继续新增；False = 已是组长，跳过。
    """
    if role_key == 'group_leader':
        dbe('DELETE FROM org_appointments WHERE node_id=? AND member_id=? AND role_key=? AND id!=?',
            (node_id, member_id, 'member', exclude_appt_id or 0))
        return True
    if role_key == 'member':
        rows = dbq('SELECT 1 AS hit FROM org_appointments WHERE node_id=? AND member_id=?'
                   ' AND role_key=? AND id!=? LIMIT 1',
                   (node_id, member_id, 'group_leader', exclude_appt_id or 0))
        return not rows
    return True


def _role_scope_nodes(username: str, role_keys) -> set:
    """担任指定岗位的节点**及其全部后代**（任命管辖范围的通用闭包）。

    与 _binding_manager_nodes 同款结构，但岗位集合可参数化 ——
    任命分级校验按「任命者岗位」取范围：center_head/gm → 中心子树；
    dept_head → 部门子树。
    """
    keys = [k for k in (role_keys or []) if k]
    if not keys:
        return set()
    marks = ','.join('?' * len(keys))
    rows = dbq(f"""SELECT a.node_id FROM org_appointments a
                   JOIN team_members m ON m.id=a.member_id
                   WHERE m.account=? AND a.role_key IN ({marks})""",
               (username,) + tuple(keys))
    if not rows:
        return set()
    kids = defaultdict(list)
    for r in dbq('SELECT id, parent_id FROM org_nodes'):
        kids[r['parent_id']].append(r['id'])
    out, stack = set(), [r['node_id'] for r in rows]
    while stack:
        nid = stack.pop()
        if nid in out:
            continue
        out.add(nid)
        stack.extend(kids.get(nid, []))
    return out


# 任命分级（2026-11-05 用户需求）：
#   · dept_head（部门长）→ 仅 **中心负责人 / 总经理** 可任命（管理员同样有权）
#   · group_leader / member（组长 / 组员）→ 仅 **部门长** 可任命（管理员同样有权）
#   · 其余岗位（center_head / gm / backbone 类）→ 仅管理员
_APPOINT_RULES = {
    'dept_head':     (('center_head', 'gm'), '部门长仅可由中心负责人/总经理（或管理员）任命'),
    'group_leader':  (('dept_head',),        '组长仅可由部门长（或管理员）任命'),
    'member':        (('dept_head',),        '组员仅可由部门长（或管理员）任命'),
    # T-250 周报集成：文书岗位的指定分级（流程岗，不进架构负责人口径 —— 见 #228）
    'dept_clerk':    (('dept_head',),        '部门文书仅可由部门长（或管理员）指定'),
    'center_clerk':  (('center_head', 'gm'), '中心文书仅可由中心负责人/总经理（或管理员）指定'),
}


def _check_appoint_perm(username: str, node: dict, role_key: str):
    """任命 / 罢免的分级校验（2026-11-05）。

    · 管理员 / 超管：任意节点任意岗位；
    · 中心负责人 / 总经理：可任命（罢免）其管辖中心子树内**部门节点**的部门长；
    · 部门长：可任命（罢免）其管辖部门子树内的**组长与组员**；
    · 其余岗位仅管理员。目标节点不在任命者管辖范围内 → 403。
    """
    if is_admin(username):
        return
    rule = _APPOINT_RULES.get(role_key)
    if not rule:
        raise HTTPException(403, '该岗位仅管理员可任命')
    need, tip = rule
    scope = _role_scope_nodes(username, need)
    if not scope or node['id'] not in scope:
        raise HTTPException(403, tip + '；且目标节点须在其管辖范围内')


def _appointable_role_keys(username: str, node: dict) -> list:
    """该用户在指定节点**可任命的岗位 key 列表**（树接口能力位，前端只消费）。

    ⚠️ 与 _check_appoint_perm 同一判定 —— 前端展示与后端校验永不漂移。
    """
    all_roles = [d['role_key'] for d in _org_role_defs(node['node_type'])]
    if is_admin(username):
        return all_roles
    out = []
    for rk in all_roles:
        rule = _APPOINT_RULES.get(rk)
        if not rule:
            continue
        scope = _role_scope_nodes(username, rule[0])
        if node['id'] in scope:
            out.append(rk)
    return out


def _nearest_dept_ancestor(node_id: int) -> int:
    """向上找最近的**部门(dept)**祖先节点 id（含自身）；找不到返回 0。"""
    nid = node_id
    seen = set()
    while nid and nid not in seen:
        seen.add(nid)
        row = dbq('SELECT id, parent_id, node_type FROM org_nodes WHERE id=?', (nid,))
        if not row:
            return 0
        if row[0]['node_type'] == 'dept':
            return nid
        nid = row[0]['parent_id']
    return 0


def _auto_arch_participant(dept_node_id: int, account: str):
    """任命组长/组员后，把该成员**默认加为所属部门的架构参与人**（2026-11-05）。

    org_nodes.participants 是多来源累积字段（显式配置 + 任命自动加入），
    已存在则跳过；罢免任命**不**自动移除（保留显式配置语义）。
    """
    acc = (account or '').strip()
    if not dept_node_id or not acc:
        return
    row = dbq('SELECT participants FROM org_nodes WHERE id=?', (dept_node_id,))
    if not row:
        return
    cur = [x.strip() for x in ((row[0]['participants'] or '').split(',')) if x.strip()]
    if acc not in cur:
        cur.append(acc)
        dbe('UPDATE org_nodes SET participants=? WHERE id=?', (','.join(cur), dept_node_id))


# ---------------- 部门 ↔ 架构参与人强映射（#165） ----------------
# 部门数据模型：team_members.departments（逗号分隔节点名）= **单一来源**；
#   · 个人界面 /api/profile 与 账号管理 PUT /api/team/{mid} 都写这一列（双向同步一致）；
#   · org_nodes.participants（存账号，多来源累积字段）由部门选择**强映射**：
#     选中部门 → 账号加入该节点参与人；部门级未选中 → 从参与人移除；
#   · 中心节点（财务中心）参与人恒为全员 → 只增不减地补齐全部账号。
def _top2_dept_nodes():
    """前两级架构节点（center + dept），按架构管理排序（上移/下移维护的 sort）。"""
    return dbq("SELECT id, name, node_type FROM org_nodes"
               " WHERE node_type IN ('center','dept') ORDER BY sort, id")


def _top2_dept_names():
    return [r['name'] for r in _top2_dept_nodes()]


def _clean_dept_list(raw_list):
    """部门名单清洗：去空白、截断、去重；出现未知部门名直接拒绝（前端下拉只出合法项）。"""
    valid = set(_top2_dept_names())
    out = []
    for x in (raw_list or []):
        x = (x or '').strip()[:60]
        if not x:
            continue
        if x not in valid:
            raise HTTPException(400, '未知的部门：%s' % x)
        if x not in out:
            out.append(x)
    return out


def _set_member_departments(member_id: int, depts):
    """写成员部门（单一来源列）+ 强映射同步架构参与人。"""
    dbe('UPDATE team_members SET departments=? WHERE id=?', (','.join(depts), member_id))
    _sync_dept_participants_for_member(member_id)


def _strip_member_rosters(member_id: int, action: str = '离岗'):
    """把成员从现有名单中剔除（T-013c 离岗/删除共用）。

    剔除范围：
    · 任命：org_appointments 全部任职记录（负责人/管理员等岗位即被卸下）；
    · 负责人：org_nodes.owner / workgroups.leader 中按姓名或账号匹配的条目；
    · 参与人：org_nodes.participants（存账号）全节点剔除。

    ⚠️ 历史数据一律不动 —— cards 的 owner/participants/评论等记录的是
    「当时谁干的」，离岗/删除不影响其展示，仅不再出现在新名单与筛选里。
    """
    m = dbq('SELECT account, name FROM team_members WHERE id=?', (member_id,))
    if not m:
        return 0
    acc, mname = (m[0]['account'] or '').strip(), m[0]['name'] or ''
    changed = 0
    # ① 任命
    dbe('DELETE FROM org_appointments WHERE member_id=?', (member_id,))
    changed += 1
    # ② 节点负责人 + 参与人（全节点；participants 存账号，owner 姓名与账号双口径）
    for n in dbq('SELECT id, owner, participants FROM org_nodes'):
        owner = (n['owner'] or '').strip()
        parts = [x.strip() for x in (n['participants'] or '').split(',') if x.strip()]
        new_owner, new_parts = owner, parts
        if owner and owner not in ('__perm_arch', '__perm_xarch') and mname and mname in owner:
            new_owner = ';'.join(x.strip() for x in owner.replace(';', ',').split(',')
                                 if x.strip() and x.strip() not in (mname, acc))
        if acc and acc in parts:
            new_parts = [x for x in parts if x != acc]
        elif mname and mname in parts:
            new_parts = [x for x in parts if x != mname]
        if new_owner != owner or new_parts != parts:
            dbe('UPDATE org_nodes SET owner=?, participants=? WHERE id=?',
                (new_owner, ','.join(new_parts), n['id']))
            changed += 1
    # ③ 工作组负责人（leader 存姓名，顿号/分号/逗号混存的旧数据按分隔符拆）
    for w in dbq('SELECT id, leader FROM workgroups'):
        leader = (w['leader'] or '').strip()
        if not leader or not mname or mname not in leader:
            continue
        new_leader = ';'.join(x.strip() for x in leader.replace('；', ';').replace('、', ';').replace(',', ';').split(';')
                              if x.strip() and x.strip() != mname)
        dbe('UPDATE workgroups SET leader=? WHERE id=?', (new_leader, w['id']))
        changed += 1
    return changed


def _sync_dept_participants_for_member(member_id: int):
    """把单个成员的部门选择映射到前两级节点的参与人（participants，存账号）。

    · 部门节点：选中 → 账号加入；未选中 → 账号移除（部门级参与人由部门字段驱动）；
    · 中心节点：恒为全员（_ensure_center_participants_all 只增不减）；
    · 成员未绑定账号：参与人存账号、无处挂载，跳过（部门字段照常保存）。
    ⚠️ 小组（group）层参与人不受影响 —— 那是【架构管理】任命/显式配置的领地。
    """
    m = dbq('SELECT account, departments FROM team_members WHERE id=?', (member_id,))
    if not m:
        return
    depts = {x.strip() for x in (m[0]['departments'] or '').split(',') if x.strip()}
    acc = (m[0]['account'] or '').strip()
    if acc:
        for n in _top2_dept_nodes():
            if n['node_type'] != 'dept':
                continue
            row = dbq('SELECT participants FROM org_nodes WHERE id=?', (n['id'],))
            if not row:
                continue
            cur = [x.strip() for x in (row[0]['participants'] or '').split(',') if x.strip()]
            has = acc in cur
            should = n['name'] in depts
            if should and not has:
                cur.append(acc)
                dbe('UPDATE org_nodes SET participants=? WHERE id=?', (','.join(cur), n['id']))
            elif (not should) and has:
                cur = [x for x in cur if x != acc]
                dbe('UPDATE org_nodes SET participants=? WHERE id=?', (','.join(cur), n['id']))
    _ensure_center_participants_all()


def _ensure_center_participants_all():
    """中心节点（财务中心）参与人 = 全员：把全部有账号成员补进参与人（只增不减）。

    「只增不减」：不剔除任何已有参与人（可能是架构管理显式配置或任命自动加入的）。
    ⚠️ T-013c：离岗成员不补 —— 已被名单剔除的人员不再回流。
    """
    accounts = [r['account'].strip() for r in dbq(
        "SELECT account FROM team_members WHERE account!='' AND IFNULL(status,'')!='departed'")]
    if not accounts:
        return
    for n in dbq("SELECT id, participants FROM org_nodes WHERE node_type='center'"):
        cur = [x.strip() for x in (n['participants'] or '').split(',') if x.strip()]
        curset = set(cur)
        add = [a for a in accounts if a not in curset]
        if add:
            dbe('UPDATE org_nodes SET participants=? WHERE id=?', (','.join(cur + add), n['id']))

def _org_sync_legacy(node_id: int):
    """把新模型的任职关系回写到旧表 workgroups.leader 与 team_members.workgroups。
    旧权限逻辑（_leader_boards / _group_boards）读的是这两个字段，
    回写保证新旧模型在权限判定上完全一致。"""
    node = _org_node(node_id)
    if not node:
        return
    # 1) leader：取该节点的唯一槽位岗位任职人（组长/部门长/中心负责人）
    leader = ''
    rows = dbq('''SELECT m.name FROM org_appointments a
                  JOIN team_members m ON m.id=a.member_id
                  WHERE a.node_id=? AND a.role_key IN ('group_leader','dept_head','center_head','gm')
                  ORDER BY CASE a.role_key WHEN 'center_head' THEN 0 WHEN 'dept_head' THEN 1
                                           WHEN 'gm' THEN 2 ELSE 3 END LIMIT 1''', (node_id,))
    if rows:
        leader = rows[0]['name']
    wg_id = node.get('wg_id') or 0
    if wg_id:
        dbe('UPDATE workgroups SET leader=? WHERE id=?', (leader, wg_id))
    # 2) team_members.workgroups：把「组员/骨干」任职回写成分号串
    #    仅回写常规小组/专项小组节点（与旧语义一致：成员归属到组，部门靠父链传导）
    if node['node_type'] in ('group', 'special'):
        for m in dbq('''SELECT a.member_id, t.name FROM org_appointments a
                        JOIN team_members t ON t.id=a.member_id
                        WHERE a.node_id=? AND a.role_key IN ('member','dept_backbone','center_backbone')''',
                     (node_id,)):
            row = dbq('SELECT workgroups FROM team_members WHERE id=?', (m['member_id'],))
            if not row:
                continue
            gs = [x.strip() for x in (row[0]['workgroups'] or '').split(';') if x.strip()]
            if node['name'] not in gs:
                gs.append(node['name'])
                dbe('UPDATE team_members SET workgroups=? WHERE id=?', (';'.join(gs), m['member_id']))

def _org_sync_member_legacy(member_id: int):
    """成员侧回写：移除某成员在指定节点的全部任职时，同步清理 workgroups 串"""
    rows = dbq('''SELECT n.name FROM org_appointments a JOIN org_nodes n ON n.id=a.node_id
                  WHERE a.member_id=? AND n.node_type IN ('group','special')''', (member_id,))
    names = set(r['name'] for r in rows)
    row = dbq('SELECT workgroups FROM team_members WHERE id=?', (member_id,))
    if not row:
        return
    gs = [x.strip() for x in (row[0]['workgroups'] or '').split(';') if x.strip()]
    # 🔴 2026-11-17 #130：保留条件原写反（`g not in names`）——会**移除仍有任职的组、
    #    保留已无任职的组**，legacy 串与实际任职长期反向偏离（王伟娜：串里无收入组、
    #    却挂着已删除的统筹）。正解：保留「仍有任职」的组。
    keep = [g for g in gs if g in names]
    if keep != gs:
        dbe('UPDATE team_members SET workgroups=? WHERE id=?', (';'.join(keep), member_id))


def _org_sync_member_depts(member_id: int, node_id: int):
    """T-267i113（用户 2026-12-04）：罢免负责人后同步 team_members.departments。

    背景：departments 是**权限口径**（部门同事可见性、看板负责人候选池都按它挂人），
    但此前只有 workgroups 被 _org_sync_member_legacy 同步、departments 没人维护 →
    赵静卸任商务部负责人后 departments 仍留着「商务部」，
    看板负责人选择器里她依旧挂在商务部下（用户报障）。

    规则（保守）：仅当该成员在这个节点上**已无任何任命**时，才把该节点名从
    departments 移除；只做移除，不重建、不覆盖手工配置的其他部门。
    """
    node = _org_node(node_id)
    if not node:
        return
    left = dbq("SELECT COUNT(*) AS c FROM org_appointments WHERE member_id=? AND node_id=?",
               (member_id, node_id))
    if left and left[0]["c"]:
        return                      # 该节点仍有其他任命 → 仍属该部门
    row = dbq("SELECT departments FROM team_members WHERE id=?", (member_id,))
    if not row:
        return
    ds = [x.strip() for x in (row[0]["departments"] or "").split(",") if x.strip()]
    name = (node.get("name") or "").strip()
    if name and name in ds:
        ds = [d for d in ds if d != name]
        dbe("UPDATE team_members SET departments=? WHERE id=?", (",".join(ds), member_id))

class OrgNodeReq(BaseModel):
    name: str
    node_type: str = 'group'
    parent_id: int = 0
    function: str = ''

class OrgAppointmentReq(BaseModel):
    node_id: int
    member_id: int
    role_key: str
    is_primary: int = 0

def _collect_node_members(node_id: int, nodes, appts, role_sort=None):
    """节点（含全部后代）的末级人员名单。

    返回 [{name, role_name, node_name, node_id}]，按姓名去重（同名人员在不同节点各占一项）。
    「末级人员」= 该节点及其后代节点上所有任职人 —— 树形组件在节点下追加人员层时使用。

    ⚠️ `node_id` = 该人员**实际任职所在**的节点 id。
    前端树形组件据此把人员挂到「真正所属的那个节点」下，
    否则父节点的成员表（含全部后代）会与子节点的成员表重复 —— 同一批人
    在树上出现两次（父节点一份、子节点一份），看起来就是「树状展开异常」。

    ⚠️ #164（用户确认）：岗位标签 = **该人员所挂节点上的最高岗位**
      （同节点多条任命按 org_roles.sort 取最小；跨节点不合并）——
      原实现按遍历顺序取第一条，「组员」任命（先创建）排在「组长」之前
      → 升组长后各架构树仍显示「组员」。
    """
    by_parent = defaultdict(list)
    for n in nodes:
        by_parent[n['parent_id']].append(n)
    name_by_id = {n['id']: n['name'] for n in nodes}
    type_of = {n['id']: n['node_type'] for n in nodes}
    role_sort = role_sort or {}
    out = []
    seen = set()
    stack = [node_id]
    while stack:
        cur = stack.pop()
        # 本节点任命按岗位高→低排序，去重取首条 = 该人在此节点的最高岗位
        appt_list = sorted(appts.get(cur, []),
                           key=lambda a: role_sort.get((type_of.get(cur, ''), a.get('role_key') or ''), 99))
        for a in appt_list:
            nm = a.get('member_name') or ''
            if not nm or nm in seen:
                continue          # 同一人只在最靠近的节点出现一次，避免父节点重复列出
            seen.add(nm)
            out.append({'name': nm,
                        'role_name': a.get('role_name') or '',
                        'node_name': name_by_id.get(cur, ''),
                        'node_id': cur})
        # by_parent 的 value 是节点 dict 列表，这里要的是**节点 id**
        stack.extend(child['id'] for child in by_parent.get(cur, []))
    out.sort(key=lambda x: (x['node_name'], x['name']))
    return out


class OrgReorderReq(BaseModel):
    direction: str            # 'up' | 'down'


@app.post('/api/org/nodes/{node_id}/reorder')
def reorder_org_node(node_id: int, req: OrgReorderReq, username: str = Depends(require_admin),
                     request: Request = None):
    """架构节点手工排序（2026-11-09 #103）：上移/下移，**仅限管理员/超级管理员**。

    · 只在**同级兄弟节点**之间交换（同 parent_id）→ 移动不可跨越不同层级；
    · 排序持久化在 org_nodes.sort；/api/org/tree（架构管理界面）、
      _dept_nodes/_dept_order（目录界面部门顺序）统一按 sort, id 排 →
      架构管理从上到下 = 目录从左上到右下；
    · sort 历史全 0 → 每次交换前先按当前顺序归一化重编 0..n-1。
    """
    if req.direction not in ('up', 'down'):
        raise HTTPException(400, 'direction 只能是 up 或 down')
    row = dbq('SELECT id, parent_id FROM org_nodes WHERE id=?', (node_id,))
    if not row:
        raise HTTPException(404, '节点不存在')
    # 编辑锁（2026-11-12 补缺）：排序以被移动节点为锁粒度（新认领写完即释放）
    _lk = 'org:' + str(node_id)
    _fresh = _lock_oneshot(_lk, username, '节点', '排序')
    parent_id = row[0]['parent_id']
    ids = [r['id'] for r in dbq(
        'SELECT id FROM org_nodes WHERE parent_id=? ORDER BY sort, id', (parent_id,))]
    if node_id not in ids:
        raise HTTPException(404, '节点不在其父节点下（数据异常）')
    i = ids.index(node_id)
    j = i - 1 if req.direction == 'up' else i + 1
    if j < 0 or j >= len(ids):
        if _fresh:
            _lock_release(_lk, username)
        return {'ok': True, 'moved': False, 'reason': 'already_at_edge'}
    for idx, nid in enumerate(ids):
        dbe('UPDATE org_nodes SET sort=? WHERE id=?', (idx, nid))
    dbe('UPDATE org_nodes SET sort=? WHERE id=?', (j, node_id))
    dbe('UPDATE org_nodes SET sort=? WHERE id=?', (i, ids[j]))
    audit_log(username, client_ip(request), 'update', '架构排序',
              f'节点 {node_id} 手动排序（{req.direction}，同级交换）', 'success')
    if _fresh:
        _lock_release(_lk, username)
    return {'ok': True, 'moved': True}


def _orphan_boards(visible=None):
    """「无架构看板」：归属架构节点已被**软删除**的看板（T-267i144，仅超级管理员可见）。

    用户需求（2026-12-04）：架构节点软删后，其下看板在常规架构树里失去入口，
    集中收纳到「无架构看板」分组，供超管启用 / 编辑 / 删除；
    **不得替换或改写看板的原归属部门**。

    ⚠️ 判定只用 `board_config.dept_node_id` 精确匹配软删节点，**不做名称回退** ——
       `_dept_node_of_board()` 的名称回退会把看板「救」到同名节点（等于改写归属），
       这里必须绕开它。
    ⚠️ 只认 `deleted=1`；节点被硬删（行不存在）仍归「未配置架构」，两者互斥。
    """
    rows = dbq("""
        SELECT cfg.board_id, cfg.dept_node_id, IFNULL(cfg.dept,'') AS cfg_dept,
               n.name AS node_name, IFNULL(n.deleted_at,'') AS deleted_at,
               IFNULL(b.board_name,'') AS board_name, IFNULL(b.archived,0) AS archived
        FROM board_config cfg
        JOIN org_nodes n ON n.id = cfg.dept_node_id
        LEFT JOIN boards b ON b.board_id = cfg.board_id
        WHERE IFNULL(cfg.dept_node_id,0) > 0 AND IFNULL(n.deleted,0) = 1
        ORDER BY n.name, b.board_name, cfg.board_id
    """)
    out = []
    for r in rows:
        if visible is not None and r['board_id'] not in visible:
            continue
        out.append({
            'board_id': r['board_id'],
            'board_name': r['board_name'] or r['board_id'],
            'archived': 1 if r['archived'] else 0,
            'dept_node_id': r['dept_node_id'],
            'dept_name': r['node_name'] or r['cfg_dept'],
            'deleted_at': r['deleted_at'] or '',
            # 超管专用接口；封存态「编辑」由前端置灰（后端 _ensure_board_not_archived 兜底）
            'can_edit': True,
            'can_delete': True,
        })
    return out


@app.get('/api/org/tree')
def get_org_tree(username: str = Depends(require_auth)):
    """组织架构树：节点 + 类型 + 岗位定义 + 任职明细（含多归属标记）"""
    nodes = [dict(r) for r in dbq(
        'SELECT id, name, node_type, parent_id, wg_id, is_anchor, function'
        " FROM org_nodes WHERE IFNULL(deleted,0)=0 ORDER BY sort, id")]   # T-267i115：软删除节点不进树
    node_type_of = {n['id']: n['node_type'] for n in nodes}
    # 每节点的岗位清单
    roles_by_type = {}
    for r in dbq('SELECT node_type, role_key, role_name, unique_slot, sort FROM org_roles ORDER BY sort, id'):
        roles_by_type.setdefault(r['node_type'], []).append(
            {'role_key': r['role_key'], 'role_name': r['role_name'], 'unique_slot': r['unique_slot']})
    # 全部任职（按节点分组）
    appts = {}
    role_names = {}
    role_sort = {}
    for r in dbq('SELECT node_type, role_key, role_name, sort FROM org_roles'):
        role_names[(r['node_type'], r['role_key'])] = r['role_name']
        role_sort[(r['node_type'], r['role_key'])] = r['sort']
    for r in dbq('''SELECT a.id, a.node_id, a.member_id, a.role_key, a.is_primary,
                           m.name AS member_name, m.account
                    FROM org_appointments a JOIN team_members m ON m.id=a.member_id
                    ORDER BY m.name'''):
        d = dict(r)
        d['is_primary'] = 1 if d.get('is_primary') else 0
        d['role_name'] = role_names.get((node_type_of.get(d['node_id'], ''), d['role_key']), d['role_key'])
        appts.setdefault(d['node_id'], []).append(d)
    # 成员的任职总数（用于「多归属」提示）
    member_nodes = defaultdict(set)
    for nid, lst in appts.items():
        for a in lst:
            member_nodes[a['member_id']].add(nid)
    for nid, lst in appts.items():
        for a in lst:
            a['other_org_count'] = len(member_nodes[a['member_id']]) - 1
    by_parent = defaultdict(list)
    for n in nodes:
        by_parent[n['parent_id']].append(n)
    # 归属部门拥有的板块（看板管理 → 架构管理的联动）
    owned = _dept_owned_boards()
    # 预取工作组绑定与节点映射（算「架构下所有看板」用，避免逐节点查库）
    wg_by_id = {r['id']: dict(r) for r in dbq('SELECT id, boards FROM workgroups')}
    nmap = _org_node_map()
    # 普通用户只看到自己可见的看板（与 /api/me 口径一致）
    visible, _cols = user_allowed(username)
    if visible is not None:
        owned = {nid: {b for b in bs if b in visible} for nid, bs in owned.items()}

    # 逐节点能力位（2026-11-03，2026-11-04 修订绑定口径）：
    #   can_config_bind → 能否在本节点**执行看板绑定**：
    #     管理员，或 部门长/小组组长（在本节点或其祖先任职 → 管辖本节点）。
    #     ⚠️ 架构负责人若非部门长/组长 → 不可绑定（只能查看）。
    #   can_manage_node → 能否增删改本节点（仅管理员）
    scope = set() if is_admin(username) else _arch_scope_nodes(dbq, username)
    leader_ids = set() if is_admin(username) else _arch_leader_nodes(dbq, username)
    bind_mgr = set() if is_admin(username) else _binding_manager_nodes(username)
    # 架构负责人（中心负责人/总经理）：管辖架构下全部节点可绑（2026-11-04 用户修订）
    arch_owner = set() if is_admin(username) else _arch_owner_nodes(username)
    # 「+子节点」可用范围（2026-11-05）：管理员全部；架构负责人 / 组长按各自管辖范围。
    add_scope = _node_add_scope(username)
    # 任命分级范围（2026-11-05）：部门长 → 中心负责人/总经理子树；组长/组员 → 部门长子树。
    #   管理员置 None = 不限（build 内直接放行全部岗位）。
    appt_scope_dept_head = (None if is_admin(username)
                            else _role_scope_nodes(username, ('center_head', 'gm')))
    appt_scope_group = (None if is_admin(username)
                        else _role_scope_nodes(username, ('dept_head',)))
    # 分级删除能力位（2026-11-20 用户需求）：center 禁删 / dept 仅超管 /
    # group 超管·管理员·部门负责人及以上（祖先链判定）。端点与能力位同口径。
    _del_heads = set() if is_admin(username) else _arch_head_nodes(dbq, username)
    _del_nmap = _org_node_map()

    def build(pid):
        out = []
        for n in by_parent.get(pid, []):
            node = dict(n)
            node['type_name'] = ORG_TYPE_NAMES.get(n['node_type'], n['node_type'])
            node['roles'] = roles_by_type.get(n['node_type'], [])
            node['appointments'] = appts.get(n['id'], [])
            node['owned_boards'] = sorted(owned.get(n['id'], set()))
            # 能力位
            in_scope = n['id'] in scope
            node['can_config_bind'] = bool(is_admin(username) or n['id'] in bind_mgr
                                           or n['id'] in arch_owner)
            node['can_manage_node'] = bool(is_admin(username))
            # 「+子节点」可用范围（2026-11-05）：管理员全部；架构负责人 / 组长按管辖范围。
            node['can_add_child'] = bool(n['id'] in add_scope)
            # 任命能力位（2026-11-05）：本节点可任命的岗位 key 列表（与后端校验同一判定）
            if appt_scope_dept_head is None:
                node['can_appoint_roles'] = [d['role_key'] for d in roles_by_type.get(n['node_type'], [])]
            else:
                _ar = []
                if n['id'] in appt_scope_dept_head:
                    _ar.append('dept_head')
                if n['id'] in appt_scope_group:
                    _ar += ['group_leader', 'member']
                node['can_appoint_roles'] = [k for k in _ar
                                             if any(d['role_key'] == k for d in roles_by_type.get(n['node_type'], []))]
            node['is_leader'] = (n['id'] in leader_ids)
            node['in_my_scope'] = bool(in_scope)
            # 分级删除能力位（2026-11-20）：前端按此渲染/隐藏「删除」键
            node['can_delete_node'] = _org_can_delete_node(username, n, _del_nmap, _del_heads)
            # 「架构下所有看板」（2026-11-03）：本节点归属的 + 全部后代小组已绑定的。
            # → 部门长/组长在板块绑定里能看到本部门架构下的全部看板。
            _arch_boards = sorted(_node_arch_boards(n, owned=owned, wg_by_id=wg_by_id, nmap=nmap))
            node['arch_boards'] = _arch_boards
            # 可勾选池：架构下所有看板 ∪ 自身已绑定（小组节点自身绑定不在 arch_boards 时也保底）
            node['bindable_boards'] = sorted(set(_arch_boards) | set(_node_bound_boards(
                n, owned=owned, wg_by_id=wg_by_id)))
            # 该节点的末级人员名单（姓名 + 岗位），供前端树形组件渲染「人员」层。
            # 取该节点的任职人 + 其所有后代节点的任职人（末级=最深层的实际人员）。
            node['members'] = _collect_node_members(n['id'], nodes, appts, role_sort)
            # 编辑锁（T-0184）：节点被他人编辑中 → 行内 🔒 提示（与事项行 locked_by 同口径：
            # locked_by=账号，locked_by_name=姓名优先显示；自己持有则前端不提示）
            node['locked_by'] = lock_mgr.who('org:%d' % n['id'])
            node['locked_by_name'] = lock_mgr.who_name('org:%d' % n['id'])
            node['children'] = build(n['id'])
            out.append(node)
        return out

    # 【未配置架构】（2026-11-20 用户需求）：归属部门缺失/失效的看板集中下发，
    # 架构管理界面以【未配置架构】分组集中展示，便于识别与删除。
    # 判定口径与看板侧栏「未配置」分组一致：board_config.dept_node_id 为 0/缺失，
    # 或指向不存在的架构节点。删除走 DELETE /api/boards/{bid}（看板负责人及以上，
    # 后端强校验），此处 can_delete 与 /api/board-config 能力位完全同口径。
    _valid_dept_ids = {n['id'] for n in nodes if n['node_type'] in ('center', 'dept')}
    _nmap_t = {n['id']: {'id': n['id'], 'name': n['name'], 'node_type': n['node_type']} for n in nodes}
    # T-247：失效 id 按归属部门名回退，避免把「归属财务中心」的看板误判成未配置
    _cfg_rows = dbq('SELECT board_id, dept, dept_node_id FROM board_config')
    _cfg_dept = {r['board_id']: _dept_node_of_board(r['dept'], r['dept_node_id'], _nmap_t)
                 for r in _cfg_rows}
    # T-267i144：归属节点**软删除**的看板归「无架构看板」（仅超管），不再混入未配置
    _cfg_raw_nid = {r['board_id']: (r['dept_node_id'] or 0) for r in _cfg_rows}
    _deleted_node_ids = {r['id'] for r in dbq('SELECT id FROM org_nodes WHERE IFNULL(deleted,0)=1')}
    _unassigned = []
    for r in dbq('SELECT board_id, board_name FROM boards WHERE archived=0 ORDER BY board_name'):
        if _cfg_raw_nid.get(r['board_id'], 0) in _deleted_node_ids:
            continue    # 归「无架构看板」分组
        _dn = _cfg_dept.get(r['board_id'], 0)
        if _dn and _dn in _valid_dept_ids:
            continue
        if visible is not None and r['board_id'] not in visible:
            continue    # 普通用户不下发不可见看板（防名称泄露）
        _unassigned.append({
            'board_id': r['board_id'], 'board_name': r['board_name'],
            'can_delete': perm_check_pass(username, perm_chain(board_id=r['board_id']),
                                          OP_DELETE, LV_BOARD_OWNER, min_level=LV_BOARD_OWNER)})
    # T-267i145（2026-12-04 用户需求）：已删除架构节点 —— 架构管理新增「已删除架构」页，
    # 展示软删节点并提供恢复。**只下发当前用户有权恢复的节点**（超管=全部；
    # 管理员=小组层；部门负责人=自己祖先链下的组），避免列表泄露与无效按钮。
    _nmap_all = {r['id']: dict(r) for r in dbq(
        'SELECT id, name, node_type, parent_id, IFNULL(deleted,0) deleted, deleted_at FROM org_nodes')}
    _heads_tree = set() if is_admin(username) else _arch_head_nodes(dbq, username)
    # T-267i147：已删除架构页 = 节点 + 其下**无存活挂靠**的关联看板（可直接编辑/删除）
    _ectx = _orphan_ctx()
    _brow = {b['board_id']: dict(b) for b in dbq(
        'SELECT board_id, board_name, IFNULL(archived,0) AS archived FROM boards')}
    _del_nodes = []
    for r in dbq('SELECT id, name, node_type, parent_id, deleted_at FROM org_nodes '
                 'WHERE IFNULL(deleted,0)=1 ORDER BY deleted_at DESC, id'):
        _nr = dict(r)
        _nr['parent_id'] = _nr['parent_id'] or 0
        if not _org_can_delete_node(username, dict(_nr, deleted=1), _nmap_all, _heads_tree):
            continue
        _bids = _node_linked_boards(_nr['id'], *_ectx)
        _nr['boards'] = [{
            'board_id': _b, 
            'board_name': (_brow.get(_b) or {}).get('board_name', '') or _b,
            'archived': int((_brow.get(_b) or {}).get('archived') or 0),
        } for _b in _bids]
        _del_nodes.append({
            'id': _nr['id'], 'name': _nr['name'], 'node_type': _nr['node_type'],
            'parent_id': _nr['parent_id'],
            'parent_name': (_nmap_all.get(_nr['parent_id']) or {}).get('name', ''),
            'deleted_at': _nr['deleted_at'] or '',
            'can_restore': True,
            'can_purge': username == SUPER_ADMIN,
            'boards': _nr['boards'],
        })
    _resp = {'tree': build(0), 'roles_by_type': roles_by_type,
             'type_names': ORG_TYPE_NAMES, 'unassigned_boards': _unassigned,
             'deleted_nodes': _del_nodes}
    # T-267i144：无架构看板 —— **仅内置超级管理员**（username == SUPER_ADMIN）下发；
    # 非超管连字段都不出现（不是空数组），避免任何名称泄露。dsy 等 role='admin' 不包含。
    if username == SUPER_ADMIN:
        _resp['orphan_boards'] = _orphan_boards(visible)
    return _resp

@app.post('/api/org/nodes')
def create_org_node(req: OrgNodeReq, username: str = Depends(require_auth), request: Request = None):
    """新增架构节点（中心/部门/常规小组/专项小组）

    权限分级（2026-11-05 用户需求）：
      · **超级管理员** → 任意层级；且**只有「＋新增节点」入口**可以选「无上级」
        （即与「财务中心」同级别的顶层节点）。
      · **架构负责人**（中心负责人/总经理）→ 只能在自己管辖架构下的节点下新增子节点。
      · **组长/部门长** → 只能在自己管辖范围内的节点下新增子节点。
    ⚠️ 上级必须**已存在**（parent_id 必须指向真实节点）；
       「无上级」= parent_id=0，仅超级管理员可达 —— 见 _check_add_parent。
    """
    name = (req.name or '').strip()
    if not name:
        raise HTTPException(400, '节点名称不能为空')
    node_type = (req.node_type or '').strip()
    _check_add_parent(username, req.parent_id)
    _check_parent_ok(node_type, req.parent_id)
    if dbq('SELECT 1 FROM org_nodes WHERE parent_id=? AND name=?', (req.parent_id, name)):
        raise HTTPException(409, f'同级下已存在同名节点「{name}」')
    cur = dbe('INSERT INTO org_nodes (name, node_type, parent_id, function)'
              ' VALUES (?,?,?,?)',
              (name, node_type, req.parent_id, (req.function or '').strip()))
    nid = cur.lastrowid
    # 同步旧表 workgroups（保持旧权限逻辑可见）
    pid = req.parent_id
    pwg = dbq('SELECT wg_id FROM org_nodes WHERE id=?', (pid,)) if pid else []
    parent_wg = pwg[0]['wg_id'] if pwg and pwg[0]['wg_id'] else 0
    if node_type == 'center':
        w = dbe('INSERT INTO workgroups (name, parent_id) VALUES (?,0)', (name,))
    else:
        w = dbe('INSERT INTO workgroups (name, parent_id) VALUES (?,?)', (name, parent_wg))
    dbe('UPDATE org_nodes SET wg_id=? WHERE id=?', (w.lastrowid, nid))
    audit_log(username, client_ip(request), 'org_node_create',
              f'节点 {name}（{ORG_TYPE_NAMES.get(node_type, node_type)}）',
              f'新增架构节点，id={nid}，上级 id={req.parent_id}', 'success')
    return {'ok': True, 'id': nid}

@app.put('/api/org/nodes/{nid}')
def update_org_node(nid: int, req: OrgNodeReq, username: str = Depends(require_admin), request: Request = None):
    """修改节点：名称 / 类型 / 上级。
       改类型或上级时会校验子节点是否仍满足层级规则（层级完整性）。"""
    node = _org_node(nid)
    if not node:
        raise HTTPException(404, '节点不存在')
    # 编辑锁（2026-11-12）：架构节点编辑弹窗开锁，key = org:<nid>
    _lk = 'org:' + str(nid)
    _fresh = _lock_oneshot(_lk, username, '节点', '编辑')
    name = (req.name or '').strip()
    if not name:
        raise HTTPException(400, '节点名称不能为空')
    node_type = (req.node_type or node['node_type']).strip()
    parent_id = req.parent_id
    _check_parent_ok(node_type, parent_id, self_id=nid)
    if dbq('SELECT 1 FROM org_nodes WHERE parent_id=? AND name=? AND id!=?', (parent_id, name, nid)):
        raise HTTPException(409, f'同级下已存在同名节点「{name}」')
    # 子节点类型约束：改类型后，子节点的上级类型必须仍被允许
    kids = dbq('SELECT id, name, node_type FROM org_nodes WHERE parent_id=?', (nid,))
    for k in kids:
        if node_type not in ORG_PARENT_RULES.get(k['node_type'], set()):
            raise HTTPException(400, f'子节点「{k["name"]}」的类型（{ORG_TYPE_NAMES.get(k["node_type"], k["node_type"])}）'
                                    f'不允许挂在「{ORG_TYPE_NAMES.get(node_type, node_type)}」下，'
                                    f'请先调整子节点')
    dbe('UPDATE org_nodes SET name=?, node_type=?, parent_id=?, function=? WHERE id=?',
        (name, node_type, parent_id, (req.function or '').strip(), nid))
    # 同步旧表
    if node.get('wg_id'):
        pwg = dbq('SELECT wg_id FROM org_nodes WHERE id=?', (parent_id,)) if parent_id else []
        parent_wg = pwg[0]['wg_id'] if pwg and pwg[0]['wg_id'] else 0
        dbe('UPDATE workgroups SET name=?, parent_id=? WHERE id=?', (name, parent_wg, node['wg_id']))
    audit_log(username, client_ip(request), 'org_node_update',
              f'节点 {name} (id={nid})', '更新架构节点', 'success')
    if _fresh:
        _lock_release(_lk, username)
    return {'ok': True}

class NodeBoardsReq(BaseModel):
    """看板绑定专项请求（2026-11-04）：boards = 逗号分隔看板 id；空串 = 清空绑定。"""
    boards: str = ''


@app.put('/api/org/nodes/{nid}/boards')
def update_node_boards(nid: int, req: NodeBoardsReq, username: str = Depends(require_writer),
                       request: Request = None):
    """看板绑定（专项接口，2026-11-04 用户需求）：

    · 权限：管理员，或 **部门长/小组组长**（在本节点或其祖先任职 → 管辖本节点）。
      架构负责人若非部门长/组长 → 403。
    · 非管理员的**新增绑定**只能选自己是负责人（boards.owner）或参与人
      （板块参与人）的看板；已有绑定保持不变（可解除，解除也是绑定操作）。
    · 仅约束「绑定看板」这一操作，**不影响**看板展示/编辑权限体系。
    · 结构（名称/类型/上级）仍走 PUT /api/org/nodes/{nid}（require_admin）。
    """
    node = _org_node(nid)
    if not node:
        raise HTTPException(404, '节点不存在')
    if node['node_type'] == 'center':
        raise HTTPException(403, '中心节点锁定全部看板，不可在此调整绑定')
    # 编辑锁（2026-11-12 补缺）：看板绑定纳入节点锁
    _lk = 'org:' + str(nid)
    _fresh = _lock_oneshot(_lk, username, '节点', '调整看板绑定')
    if not node.get('wg_id'):
        raise HTTPException(400, '该节点没有可存储绑定的载体（缺少工作组映射）')
    arch_owner = set() if is_admin(username) else _arch_owner_nodes(username)
    if not is_admin(username):
        if nid not in _binding_manager_nodes(username) and nid not in arch_owner:
            raise HTTPException(403, '仅管理员、架构负责人或该节点的部门长/小组组长可修改看板绑定')
    wg_row = dbq('SELECT boards FROM workgroups WHERE id=?', (node['wg_id'],))
    existing = set(x for x in ((wg_row[0]['boards'] if wg_row else '') or '').split(',') if x)
    boards = _norm_boards(req.boards)
    newset = set(x for x in boards.split(',') if x)
    # 「负责人/参与人」候选池限制只约束**部门长/组长**（2026-11-04 用户修订）：
    # 架构负责人可绑管辖架构下全部看板（宽池豁免）。
    if not is_admin(username) and nid not in arch_owner:
        added = newset - existing
        if added:
            illegal = sorted(added - _my_bindable_boards(username))
            if illegal:
                raise HTTPException(403, '只能绑定你是负责人或参与人的看板：' + '、'.join(illegal))
    # ⚠️ _check_child_boards 收的是 **workgroups.id**（旧表键空间）——
    #    org_nodes.parent_id 必须先映射到父节点的 wg_id（与 update_org_node 同款）。
    _prow = dbq('SELECT wg_id FROM org_nodes WHERE id=?', (node['parent_id'],))
    _pwg = _prow[0]['wg_id'] if _prow and _prow[0]['wg_id'] else 0
    _check_child_boards(_pwg, boards)
    # T-267i238：一个看板只能绑定一个小组（已被其他小组绑定 → 409，前端候选已剔除）
    _conf = _binding_conflicts(newset - existing, node['wg_id'])
    if _conf:
        if _fresh:
            _lock_release(_lk, username)
        raise HTTPException(409, '看板已被其他小组绑定：' + '、'.join('%s（%s）' % (b, n) for b, n in _conf))
    dbe('UPDATE workgroups SET boards=? WHERE id=?', (boards, node['wg_id']))
    cascade = _cascade_boards(node['wg_id'], boards)
    _apply_binding_side_effects(node['wg_id'], ','.join(existing), boards)   # T-267i238：解绑清人员 / 绑定同步负责人
    _sync_board_bind(node['wg_id'], boards, username, ','.join(existing))    # T-267i382：绑定表关联迭代
    audit_log(username, client_ip(request), 'org_node_bind', f'节点 {node["name"]} (id={nid})',
              '修改看板绑定 → [' + boards + ']' + (f'；级联调整 {len(cascade)} 个子级' if cascade else ''),
              'success')
    if _fresh:
        _lock_release(_lk, username)
    return {'ok': True, 'boards': boards, 'cascade': cascade}


def _org_can_delete_node(username: str, node, nmap, head_nodes) -> bool:
    """架构节点**分级删除**判定（2026-11-20 用户需求，delete 端点与 tree 能力位同口径）：

    · center（顶层架构，如财务中心）：任何角色均不可删除（前端亦不渲染删除键）；
    · dept（部门层大架构）：仅超级管理员（SUPER_ADMIN）可删 —— 其他任何角色
      （含普通管理员 role='admin'）均无权限；
    · group（小组层）：超级管理员 / 管理员（is_admin 全量权限惯例），
      或**部门负责人及以上** —— 目标节点祖先链（不含自身）上存在其负责节点
      （_arch_head_nodes：负责岗位任命 + org_nodes.owner 显式配置，排除小组）。
      → 各负责人只能删除自己管辖的下级架构，无权删除其他部门的架构；
      → 组长（group_leader）不视为架构负责人，不可删除任何节点。
    """
    if node['node_type'] == 'center':
        return False
    if username == SUPER_ADMIN:
        return True
    if node['node_type'] == 'dept':
        return False            # 部门层仅超级管理员
    if is_admin(username):
        return True             # 小组层：管理员全量（与全局权限惯例一致）
    cur = nmap.get(node.get('parent_id'))
    guard = 0
    while cur and guard < 20:
        guard += 1
        if cur['id'] in head_nodes:
            return True
        cur = nmap.get(cur['parent_id']) if cur.get('parent_id') else None
    return False


@app.delete('/api/org/nodes/{nid}')
def delete_org_node(nid: int, username: str = Depends(require_auth), request: Request = None):
    """删除节点 —— **软删除 + 看板封存**（T-267i115 用户 2026-12-04 口径）。

    · 节点及其未删子树标记 deleted=1（**不物理删除**）：任职关系、workgroups、
      看板归属全部原样保留，数据可恢复；树与各类列表按 IFNULL(deleted,0)=0 过滤。
    · 该范围**专属**的看板 → 封存（boards.archived=1）。
      若看板还被其他**未删**节点关联（协同部门 / 其他小组绑定）→ 不封存，
      其他节点继续使用（用户：若看板归属涉及多个节点，则其他节点保留即可）。
    · 看板归属（board_config.dept_node_id / 协同）**不改**。
    · 不再因「仍绑定着看板」拒绝删除（原 409 已移除）。

    分级权限（2026-11-20）：center 禁删 / dept 仅超管 / group 超管·管理员·部门负责人。
    """
    node = _org_node(nid)
    if not node:
        raise HTTPException(404, "节点不存在")
    if node.get("deleted"):
        raise HTTPException(409, "该节点已被删除")
    if node["node_type"] == "center":
        raise HTTPException(403, "中心节点不可删除")
    _heads = set() if is_admin(username) else _arch_head_nodes(dbq, username)
    if not _org_can_delete_node(username, dict(node), _org_node_map(), _heads):
        if node["node_type"] == "dept":
            raise HTTPException(403, "部门层架构仅超级管理员可删除")
        raise HTTPException(403, "仅超级管理员或该架构的部门负责人可删除")
    _lk = "org:" + str(nid)
    _fresh = _lock_oneshot(_lk, username, "节点", "删除")

    # ① 只算**未删**子树（已删节点不重复处理）
    _rows = [dict(r) for r in dbq("SELECT id, parent_id FROM org_nodes WHERE IFNULL(deleted,0)=0")]
    desc = _org_node_descendants(nid, rows=_rows)
    scope = set(desc) | {nid}

    # ② 收集该范围关联的看板：小组绑定（workgroups.boards）+ 部门归属/协同（board_config）
    _wg_rows = {r["id"]: dict(r) for r in dbq("SELECT id, boards FROM workgroups")}
    _node_wg = {r["id"]: dict(r) for r in dbq("SELECT id, wg_id FROM org_nodes")}
    board_ids = set()
    for _n in scope:
        _wgid = (_node_wg.get(_n) or {}).get("wg_id") or 0
        if _wgid:
            board_ids |= {x.strip() for x in ((_wg_rows.get(_wgid) or {}).get("boards") or "").split(",") if x.strip()}
    for r in dbq("SELECT board_id, dept_node_id, collab_depts FROM board_config"):
        _link = set()
        _d = r["dept_node_id"] or 0
        if _d:
            _link.add(_d)
        for _c in (r["collab_depts"] or "").split(","):
            if _c.strip().isdigit():
                _link.add(int(_c.strip()))
        if _link & scope:
            board_ids.add(r["board_id"])

    # ③ 逐看板判定：是否还有其他**未删**节点关联（有 → 保留，不封存）
    _alive = {r["id"] for r in dbq("SELECT id FROM org_nodes WHERE IFNULL(deleted,0)=0")}
    _alive_out = _alive - scope
    _wg_owner = {}
    for _n in _alive_out:
        _wgid = (_node_wg.get(_n) or {}).get("wg_id") or 0
        if not _wgid:
            continue
        for _b in ((_wg_rows.get(_wgid) or {}).get("boards") or "").split(","):
            _b = _b.strip()
            if _b:
                _wg_owner.setdefault(_b, set()).add(_n)
    _bc_link = {}
    for r in dbq("SELECT board_id, dept_node_id, collab_depts FROM board_config"):
        _s = set()
        _d = r["dept_node_id"] or 0
        if _d in _alive_out:
            _s.add(_d)
        for _c in (r["collab_depts"] or "").split(","):
            if _c.strip().isdigit() and int(_c.strip()) in _alive_out:
                _s.add(int(_c.strip()))
        if _s:
            _bc_link[r["board_id"]] = _s

    # T-267i148（2026-12-04 用户口径）：**架构被删除 → 其关联看板一律封存**，
    # 不再区分「是否还有其他存活节点共享」。封存后这些看板从常规视图（侧栏/列表/
    # 搜索/统计）退出，由**看板归属部门的部门长**在【看板管理】里看到并决定是否启用。
    archived, kept = [], []
    for _bid in sorted(board_ids):
        _n = dbe("UPDATE boards SET archived=1, archived_at=datetime('now','localtime'), "
                 "archived_by=? WHERE board_id=? AND IFNULL(archived,0)=0",
                 ("node-delete:" + username, _bid))
        if _n:
            archived.append(_bid)

    # T-267i149（2026-12-04 用户要求）：封存的看板**解除与架构的绑定关系** ——
    # 从所有 workgroups.boards 中移除（含其他存活节点），启用后由管理员/部门长
    # 在【架构管理】里重新选择绑定。不做解绑的话，看板会一直挂在一个已删架构上。
    _unbound = 0
    _bidset = set(board_ids)
    for _wg in dbq('SELECT id, boards FROM workgroups'):
        raw = (_wg['boards'] or '').strip()
        if not raw or raw == '*':
            continue
        _items = [x.strip() for x in raw.split(',') if x.strip()]
        _keep = [x for x in _items if x not in _bidset]
        if len(_keep) != len(_items):
            dbe('UPDATE workgroups SET boards=? WHERE id=?', (','.join(_keep), _wg['id']))
            _unbound += len(_items) - len(_keep)

    # ④ 软删除节点（不动物理行/任职/workgroups，便于恢复）
    for _dn in sorted(scope, reverse=True):
        dbe("UPDATE org_nodes SET deleted=1, deleted_at=datetime('now','localtime') WHERE id=?", (_dn,))

    audit_log(username, client_ip(request), "org_node_delete",
              '节点 %s (id=%s)' % (node["name"], nid),
              "软删除：%d 个节点、封存 %d 个看板、解绑 %d 条架构绑定"
              % (len(scope), len(archived), _unbound), "success")
    if _fresh:
        _lock_release(_lk, username)
    return {"ok": True, "soft": True, "removed_children": len(desc),
            "archived_boards": archived, "kept_boards": kept, "unbound": _unbound}

@app.post('/api/org/nodes/{nid}/restore')
def restore_org_node(nid: int, username: str = Depends(require_auth), request: Request = None):
    """恢复被软删除的架构节点（T-267i145，2026-12-04 用户需求）。

    对称于 delete_org_node：
    · 恢复 nid 及**同批删除**的后代 —— 判据 `deleted_at` 相同（删除是级联一次性打的
      时间戳）；此前被单独删除的子节点时间戳不同，不会被顺带恢复
    · 上级节点必须存活，否则提示先恢复上级（避免产生悬空节点）
    · 同级已存在同名存活节点 → 409（UNIQUE(parent_id,name)，正是用户截图里
      「同级下已存在同名节点【统筹】」的场景）
    · 连带解封「因删除该范围而封存」的看板：archived_by 以 `node-delete:` 开头
      （用户自己手动封存的看板不会被误启用）
    · **不改写任何看板归属**（board_config.dept_node_id 原样保留）

    权限与删除同口径（_org_can_delete_node）：中心不可删；部门层仅超管；
    小组层超管/管理员/部门负责人。
    """
    node = _org_node(nid)
    if not node:
        raise HTTPException(404, '节点不存在')
    # ⚠️ _org_node() 不返回 deleted/deleted_at（它用于编辑，只看存活态），必须单独查，
    # 否则会把已删节点误判成「未删除」（T-267i145 实测踩到）。
    _drow = dbq('SELECT IFNULL(deleted,0) AS deleted, deleted_at FROM org_nodes WHERE id=?', (nid,))
    if not _drow or not _drow[0]['deleted']:
        raise HTTPException(409, '该节点未被删除')
    node['deleted'] = 1
    node['deleted_at'] = _drow[0]['deleted_at'] or ''
    _nmap_all = {r['id']: dict(r) for r in dbq(
        'SELECT id, name, node_type, parent_id, IFNULL(deleted,0) deleted, deleted_at FROM org_nodes')}
    _heads = set() if is_admin(username) else _arch_head_nodes(dbq, username)
    if not _org_can_delete_node(username, dict(node), _nmap_all, _heads):
        raise HTTPException(403, '仅超级管理员或该架构的部门负责人可恢复')

    pid = node['parent_id'] or 0
    if pid:
        _p = _nmap_all.get(pid)
        if not _p:
            raise HTTPException(409, '上级节点已不存在，无法恢复')
        if _p.get('deleted'):
            raise HTTPException(409, '上级节点「%s」也已被删除，请先恢复上级节点' % _p['name'])
    _dup = dbq('SELECT id FROM org_nodes WHERE parent_id=? AND name=? AND id<>? '
               'AND IFNULL(deleted,0)=0', (pid, node['name'], nid))
    if _dup:
        raise HTTPException(409, '同级下已存在同名节点「%s」，请先重命名或删除它' % node['name'])

    _lk = 'org:' + str(nid)
    _fresh = _lock_oneshot(_lk, username, '节点', '恢复')
    try:
        # ① 同批删除的后代（只在已删节点集合里找，避免把存活节点卷入）
        _del_rows = [dict(r) for r in dbq(
            "SELECT id, parent_id FROM org_nodes WHERE IFNULL(deleted,0)=1")]
        _desc = _org_node_descendants(nid, rows=_del_rows)
        _node_ts = node.get('deleted_at') or ''
        scope = {nid} | {d for d in _desc
                         if (_nmap_all.get(d) or {}).get('deleted_at') == _node_ts}

        # ② 该范围关联的看板（与 delete 同口径：小组绑定 + 归属/协同部门）
        _wg_rows = {r['id']: dict(r) for r in dbq('SELECT id, boards FROM workgroups')}
        _node_wg = {r['id']: dict(r) for r in dbq('SELECT id, wg_id FROM org_nodes')}
        board_ids = set()
        for _n in scope:
            _wgid = (_node_wg.get(_n) or {}).get('wg_id') or 0
            if _wgid:
                board_ids |= {x.strip() for x in ((_wg_rows.get(_wgid) or {}).get('boards') or '').split(',') if x.strip()}
        for r in dbq('SELECT board_id, dept_node_id, collab_depts FROM board_config'):
            _link = set()
            if r['dept_node_id']:
                _link.add(r['dept_node_id'])
            for _c in (r['collab_depts'] or '').split(','):
                if _c.strip().isdigit():
                    _link.add(int(_c.strip()))
            if _link & scope:
                board_ids.add(r['board_id'])

        # ③ 恢复节点
        for _n in sorted(scope):
            dbe('UPDATE org_nodes SET deleted=0, deleted_at=NULL WHERE id=?', (_n,))

        # ④ 只解封「因删除而封存」的看板（archived_by 带 node-delete: 前缀）
        unarchived = []
        for _bid in sorted(board_ids):
            _b = dbq('SELECT archived, archived_by FROM boards WHERE board_id=?', (_bid,))
            if not _b or not _b[0]['archived']:
                continue
            if str(_b[0]['archived_by'] or '').startswith('node-delete:'):
                dbe("UPDATE boards SET archived=0, archived_at=NULL, archived_by=NULL "
                    "WHERE board_id=?", (_bid,))
                unarchived.append(_bid)

        audit_log(username, client_ip(request), 'org_node_restore',
                  '节点 %s (id=%s)' % (node['name'], nid),
                  '恢复 %d 个节点、解封 %d 个看板' % (len(scope), len(unarchived)), 'success')
        return {'ok': True, 'restored_nodes': len(scope),
                'unarchived_boards': unarchived,
                'node_id': nid, 'node_name': node['name']}
    finally:
        if _fresh:
            _lock_release(_lk, username)

@app.post('/api/org/nodes/{nid}/purge')
def purge_org_node(nid: int, username: str = Depends(require_auth), request: Request = None):
    """彻底删除已软删的架构节点（物理删除，不可恢复）—— T-267i147。

    用户口径（2026-12-04）：【已删除架构】页支持对架构执行彻底删除。
    · **仅内置超级管理员**（username == SUPER_ADMIN），无其他后门
    · 仅允许删除**已软删**节点（存活节点必须先走「删除」再彻底删除，防误操作）
    · 级联：同批已删后代一并物理删除；对应 workgroups 行在无节点引用时清掉
    · 节点下若仍有**存活**下级 → 拒绝（避免把存活节点变孤儿）
    · 不动物理看板；看板请在该页或看板管理里单独删除
    """
    if username != SUPER_ADMIN:
        raise HTTPException(403, '仅超级管理员可彻底删除架构节点')
    node = _org_node(nid)
    if not node:
        raise HTTPException(404, '节点不存在')
    _d = dbq('SELECT IFNULL(deleted,0) AS d FROM org_nodes WHERE id=?', (nid,))
    if not _d or not _d[0]['d']:
        raise HTTPException(409, '该节点未被删除，请先删除后再彻底删除')

    _rows = [dict(r) for r in dbq('SELECT id, parent_id, IFNULL(deleted,0) AS d FROM org_nodes')]
    _alive_children = [r['id'] for r in _rows
                       if r['parent_id'] == nid and not r['d']]
    if _alive_children:
        raise HTTPException(409, '该节点下仍有存活子节点，请先删除它们')
    _desc = _org_node_descendants(nid, rows=[r for r in _rows if r['d']])
    scope = {nid} | _desc

    _node_wg = {r['id']: (r['wg_id'] or 0) for r in dbq('SELECT id, wg_id FROM org_nodes')}
    _lk = 'org:' + str(nid)
    _fresh = _lock_oneshot(_lk, username, '节点', '彻底删除')
    try:
        for _n in sorted(scope):
            dbe('DELETE FROM org_appointments WHERE node_id=?', (_n,))
            dbe('DELETE FROM org_nodes WHERE id=?', (_n,))
        # workgroups 兼容行：无任何节点再引用时清理
        _wg_del = 0
        for _n in sorted(scope):
            _wgid = _node_wg.get(_n) or 0
            if not _wgid:
                continue
            if dbq('SELECT 1 FROM org_nodes WHERE wg_id=? LIMIT 1', (_wgid,)):
                continue
            dbe('DELETE FROM workgroups WHERE id=?', (_wgid,))
            _wg_del += 1
        audit_log(username, client_ip(request), 'org_node_purge',
                  '节点 %s (id=%s)' % (node['name'], nid),
                  '彻底删除：%d 个节点、清理 %d 个工作组行' % (len(scope), _wg_del), 'success')
        return {'ok': True, 'purged_nodes': len(scope), 'purged_workgroups': _wg_del,
                'node_name': node['name']}
    finally:
        if _fresh:
            _lock_release(_lk, username)

class OrgMoveNodeReq(BaseModel):
    """移动节点只需目标上级；名称/类型不变"""
    parent_id: int

@app.post('/api/org/nodes/{nid}/move')
def move_org_node(nid: int, req: OrgMoveNodeReq, username: str = Depends(require_admin), request: Request = None):
    """移动节点（换上级）：跨部门组 / 调整层级。
       校验：目标上级类型合法、不成环、子节点类型仍兼容。"""
    node = _org_node(nid)
    if not node:
        raise HTTPException(404, '节点不存在')
    if node['node_type'] == 'center':
        raise HTTPException(403, '中心节点不可移动')
    # 编辑锁（2026-11-12 补缺）：节点移动纳入节点锁
    _lk = 'org:' + str(nid)
    _fresh = _lock_oneshot(_lk, username, '节点', '移动')
    new_parent = req.parent_id
    _check_parent_ok(node['node_type'], new_parent, self_id=nid)
    kids = dbq('SELECT id, name, node_type FROM org_nodes WHERE parent_id=?', (nid,))
    for k in kids:
        if node['node_type'] not in ORG_PARENT_RULES.get(k['node_type'], set()):
            raise HTTPException(400, f'子节点「{k["name"]}」的类型不允许挂在目标上级下，'
                                    f'请先调整子节点')
    dbe('UPDATE org_nodes SET parent_id=? WHERE id=?', (new_parent, nid))
    if node.get('wg_id'):
        pwg = dbq('SELECT wg_id FROM org_nodes WHERE id=?', (new_parent,)) if new_parent else []
        parent_wg = pwg[0]['wg_id'] if pwg and pwg[0]['wg_id'] else 0
        dbe('UPDATE workgroups SET parent_id=? WHERE id=?', (parent_wg, node['wg_id']))
    audit_log(username, client_ip(request), 'org_node_move',
              f'节点 {node["name"]} (id={nid})', f'移动到上级 id={new_parent}', 'success')
    if _fresh:
        _lock_release(_lk, username)
    return {'ok': True}

@app.post('/api/org/appointments')
def create_org_appointment(req: OrgAppointmentReq, username: str = Depends(require_auth), request: Request = None):
    """新增任职关系：一人多岗 / 一人多组织。
       校验：节点存在、成员存在、岗位属于该节点类型、唯一槽位不被占。
       权限（2026-11-05 分级）：管理员任意；部门长 → 中心负责人/总经理；
       组长/组员 → 部门长；任命组长/组员后成员**默认成为所属部门的架构参与人**。"""
    node = _org_node(req.node_id)
    if not node:
        raise HTTPException(404, '节点不存在')
    # 编辑锁（2026-11-12 补缺）：任命纳入节点锁（新认领写完即释放）
    _lk = 'org:' + str(req.node_id)
    _fresh = _lock_oneshot(_lk, username, '节点', '新增任命')
    m = dbq('SELECT id, name, account FROM team_members WHERE id=?', (req.member_id,))
    if not m:
        raise HTTPException(404, '成员不存在')
    role_key = (req.role_key or '').strip()
    _check_role_allowed(node['node_type'], role_key)
    _check_appoint_perm(username, node, role_key)
    _check_unique_slot(req.node_id, role_key, req.member_id)
    # T-267i165：一人只能隶属一个常规小组（专项小组不限；骨干/文书豁免）
    _grp_err = _single_group_scope_error(req.member_id, node, role_key)
    if _grp_err:
        raise HTTPException(400, _grp_err)
    # T-267i175：部门长不能兼任组长/组员
    _dh_err = _dept_head_group_error(req.member_id, node, role_key)
    if _dh_err:
        raise HTTPException(400, _dh_err)
    # T-267i184：流程岗位互斥（文书除外）
    _rk_err = _role_exclusive_error(req.member_id, role_key, req.node_id)
    if _rk_err:
        raise HTTPException(400, _rk_err)
    # T-267i166（2026-12-05 用户口径）：组长 ⇄ 组员 互斥，套用负责人/参与人同一套逻辑 ——
    # 当选组长时**自动从该小组组员除名**（静默、无提示）；已是组长时再加组员 → 静默忽略。
    if role_key in ('group_leader', 'member') and node['node_type'] in ('group', 'special'):
        if not _excl_same_node_appoint(req.node_id, req.member_id, role_key):
            if _fresh:
                _lock_release(_lk, username)
            return {'ok': True, 'noop': True}
    try:
        dbe('INSERT INTO org_appointments (node_id, member_id, role_key, is_primary) VALUES (?,?,?,?)',
            (req.node_id, req.member_id, role_key, 1 if req.is_primary else 0))
    except sqlite3.IntegrityError:
        raise HTTPException(409, '该成员在此节点已有该岗位')
    _org_sync_legacy(req.node_id)
    # T-267i175/i184：当选部门长/中心负责人/总经理 → 自动移除其组长/组员任命（高岗优先，静默）
    if role_key in _WK_HIGH_ROLES:
        _excl_group_roles_for_dept_head(req.member_id)
    # 任命组长/组员/部门骨干 → 默认成为所属部门的**架构参与人**
    # （角色配置参照表：部门层面架构参与人来源 = 部门骨干、组长、组员）
    if role_key in ('group_leader', 'member', 'dept_backbone'):
        _auto_arch_participant(_nearest_dept_ancestor(req.node_id), m[0]['account'])
    if role_key == 'group_leader':
        _sync_boards_owner_for_node(req.node_id)   # T-267i238：组长上任 → 绑定看板负责人同步
    audit_log(username, client_ip(request), 'org_appointment_create',
              f'{m[0]["name"]} @ {node["name"]}',
              f'新增任职，岗位 {role_key}' + ('（已同步架构参与人）' if role_key in ('group_leader', 'member') else ''),
              'success')
    if _fresh:
        _lock_release(_lk, username)
    return {'ok': True}

@app.delete('/api/org/appointments/{aid}')
def delete_org_appointment(aid: int, username: str = Depends(require_auth), request: Request = None):
    """删除任职关系（罢免）。权限与任命同分级（2026-11-05）。"""
    row = dbq('''SELECT a.id, a.node_id, a.member_id, a.role_key, m.name AS member_name
                 FROM org_appointments a JOIN team_members m ON m.id=a.member_id WHERE a.id=?''', (aid,))
    if not row:
        raise HTTPException(404, '任职关系不存在')
    node = _org_node(row[0]['node_id'])
    if not node:
        raise HTTPException(404, '节点不存在')
    # 编辑锁（2026-11-12 补缺）：罢免纳入节点锁（新认领写完即释放）
    _lk = 'org:' + str(row[0]['node_id'])
    _fresh = _lock_oneshot(_lk, username, '节点', '移除任命')
    _check_appoint_perm(username, node, row[0]['role_key'])
    dbe('DELETE FROM org_appointments WHERE id=?', (aid,))
    _org_sync_legacy(row[0]['node_id'])
    _org_sync_member_legacy(row[0]['member_id'])
    # T-267i113：罢免**部门/中心负责人** → 若该部门已无其任命，同步清掉 departments 里的部门名，
    #   否则会残留在看板负责人候选池（候选池按 departments 挂人）。
    if row[0]['role_key'] in ('dept_head', 'center_head'):
        _org_sync_member_depts(row[0]['member_id'], row[0]['node_id'])
    if row[0]['role_key'] == 'group_leader':
        _sync_boards_owner_for_node(row[0]['node_id'])   # T-267i238：组长离任 → 负责人清空/同步
    audit_log(username, client_ip(request), 'org_appointment_delete',
              f'{row[0]["member_name"]}', '删除任职关系', 'success')
    if _fresh:
        _lock_release(_lk, username)
    return {'ok': True}

@app.get('/api/org/members/{member_id}/appointments')
def get_member_appointments(member_id: int, username: str = Depends(require_auth)):
    """某人的全部任职（多归属视图）：横跨哪些节点、担任什么岗位"""
    rows = dbq('''SELECT a.id, a.node_id, a.role_key, a.is_primary, r.role_name, r.unique_slot,
                         n.name AS node_name, n.node_type
                  FROM org_appointments a
                  JOIN org_nodes n ON n.id=a.node_id
                  LEFT JOIN org_roles r ON r.node_type=n.node_type AND r.role_key=a.role_key
                  WHERE a.member_id=? ORDER BY n.id, a.role_key''', (member_id,))
    out = []
    for r in rows:
        d = dict(r)
        d['is_primary'] = 1 if d.get('is_primary') else 0
        d['type_name'] = ORG_TYPE_NAMES.get(d['node_type'], d['node_type'])
        out.append(d)
    return {'appointments': out}

class OrgMoveApptReq(BaseModel):
    appt_id: int
    node_id: int = 0        # 0=不换节点
    role_key: str = ''      # 空=不换岗位

@app.post('/api/org/appointments/move')
def move_org_appointment(req: OrgMoveApptReq, username: str = Depends(require_admin), request: Request = None):
    """调整任职：换节点（一人多组织的维护入口）或换岗位。
       校验与新增一致：目标节点类型允许该岗位、唯一槽位未被他人占用。"""
    row = dbq('''SELECT a.id, a.node_id, a.member_id, a.role_key, m.name AS member_name
                 FROM org_appointments a JOIN team_members m ON m.id=a.member_id WHERE a.id=?''',
               (req.appt_id,))
    if not row:
        raise HTTPException(404, '任职关系不存在')
    old_node = row[0]['node_id']
    new_node = req.node_id or old_node
    new_role = (req.role_key or '').strip() or row[0]['role_key']
    node = _org_node(new_node)
    if not node:
        raise HTTPException(404, '目标节点不存在')
    # 编辑锁（2026-11-12 补缺）：任职调整纳入目标节点锁（新认领写完即释放）
    _lk = 'org:' + str(new_node)
    _fresh = _lock_oneshot(_lk, username, '节点', '调整任命')
    _check_role_allowed(node['node_type'], new_role)
    _check_unique_slot(new_node, new_role, row[0]['member_id'], exclude_id=req.appt_id)
    # T-267i165：调整任命同样受「一人一个常规小组」约束（排除自身）
    _grp_err = _single_group_scope_error(row[0]['member_id'], node, new_role,
                                         exclude_appt_id=req.appt_id)
    if _grp_err:
        raise HTTPException(400, _grp_err)
    # T-267i175：调整任命同样禁止「部门长兼任组长/组员」
    _dh_err = _dept_head_group_error(row[0]['member_id'], node, new_role)
    if _dh_err:
        raise HTTPException(400, _dh_err)
    # T-267i184：调整任命同样受流程岗位互斥约束（排除自身这条任命）
    _rk_err = _role_exclusive_error(row[0]['member_id'], new_role, new_node, req.appt_id)
    if _rk_err:
        raise HTTPException(400, _rk_err)
    # T-267i166：调整任命同样遵循组长/组员互斥（当选组长 → 删同组组员）
    if new_role in ('group_leader', 'member') and node['node_type'] in ('group', 'special'):
        if not _excl_same_node_appoint(new_node, row[0]['member_id'], new_role,
                                       exclude_appt_id=req.appt_id):
            raise HTTPException(409, '该成员已是本组组长，不能再设为组员')
    try:
        dbe('UPDATE org_appointments SET node_id=?, role_key=? WHERE id=?',
            (new_node, new_role, req.appt_id))
    except sqlite3.IntegrityError:
        raise HTTPException(409, '该成员在目标节点已有该岗位')
    _org_sync_legacy(old_node)
    _org_sync_legacy(new_node)
    # T-267i175/i184：调整为高岗（部门长/中心负责人/总经理）→ 自动移除其组长/组员任命
    if new_role in _WK_HIGH_ROLES:
        _excl_group_roles_for_dept_head(row[0]['member_id'])
    _org_sync_member_legacy(row[0]['member_id'])
    # T-267i238：组长岗位变动（原节点/新节点）→ 绑定看板负责人同步
    if row[0]['role_key'] == 'group_leader' or new_role == 'group_leader':
        _sync_boards_owner_for_node(old_node)
        _sync_boards_owner_for_node(new_node)
    audit_log(username, client_ip(request), 'org_appointment_move',
              f'{row[0]["member_name"]}',
              f'任职调整：节点 {old_node} → {new_node}，岗位 {row[0]["role_key"]} → {new_role}', 'success')
    if _fresh:
        _lock_release(_lk, username)
    return {'ok': True}


# ---------------- API：看板管理（配置板块：年份/归属部门/属性/状态） ----------------
# 枚举可选值（与 DB CHECK 约束保持一致，应用层二次校验，越界即 400）
# 部门的**有序**列表：目录树按此顺序渲染顶层部门节点（空部门同样占位）。
# 实际可选部门以【架构管理】的部门层级为准（_dept_names()/_dept_order()），
# 这里的固定清单仅作为架构为空时的历史回退。
DEPT_ORDER = ['财务中心', '核算部', '总账部', '管理部', '资金部', '商务部']
ALLOWED_DEPTS = set(DEPT_ORDER)
ALLOWED_STATUSES = {'启用', '封存'}

class BoardConfigReq(BaseModel):
    """看板配置：**不再含归属年份** —— 年份已下沉到【板块】层（board_columns.year）。

    每个板块绑定唯一归属年份；看板只是板块的容器，
    一个看板下的不同板块可以属于不同年份。
    """
    board_id: str = ''      # 关联的真实看板 id（boards ∪ cards 派生的 board_id）
    dept: str              # 归属部门名称（须是架构中的中心/部门）
    dept_node_id: int = 0  # 归属部门对应的 org_nodes.id（0=未指定，按名称解析）
    # T-267i217：attr（日常/专项）已下线 —— 该属性只存在于板块层（board_columns.nature）
    status: str = '启用'
    remark: str = ''
    collab_depts: Optional[List[str]] = None  # T-013d 协作部门（org_nodes.id 字符串数组）；None=本次不动

def _clean_collab_depts(dept_node_id: int, raw):
    """协作部门清单校验（T-013d）：仅中心级归属可配，且必须是该中心的**直属部门子节点**。

    返回排序去重后的逗号串；非法/越权节点直接剔除（不报错，配置容错）。
    """
    if raw is None:
        return None
    ids = []
    for x in raw or []:
        try:
            nid = int(str(x).strip())
        except Exception:
            continue
        row = dbq("SELECT id FROM org_nodes WHERE id=? AND node_type='dept' AND parent_id=?",
                  (nid, dept_node_id))
        if row:
            ids.append(nid)
    return ','.join(str(i) for i in sorted(set(ids)))

def _resolve_dept_node(dept, dept_node_id=0):
    """归属部门 → 架构节点。优先按 dept_node_id 解析，其次按名称解析。

    返回 (node_id, name, is_center)。找不到对应部门节点时返回 (0, dept, 0)，
    由调用方决定是否放行（历史数据里可能存在已删除的部门名）。
    """
    kinds = ('center', 'dept')
    if dept_node_id:
        row = dbq('SELECT id, name, node_type FROM org_nodes WHERE id=? AND node_type IN (?,?)',
                  (dept_node_id,) + kinds)
        if row:
            return row[0]['id'], row[0]['name'], 1 if row[0]['node_type'] == 'center' else 0
    name = (dept or '').strip()
    if name:
        row = dbq('SELECT id, name, node_type FROM org_nodes WHERE name=? AND node_type IN (?,?)'
                  ' ORDER BY id LIMIT 1', (name,) + kinds)
        if row:
            return row[0]['id'], row[0]['name'], 1 if row[0]['node_type'] == 'center' else 0
    return 0, name, 0

def _validate_board_config(dept, status, allow_missing_dept=False):
    """allow_missing_dept=True：归属**未变更**时跳过部门名校验 ——
    「无架构看板」的原归属节点已软删，保留原值必须放行（T-267i144）。"""
    if not allow_missing_dept and dept not in _dept_names():
        raise HTTPException(400, '归属部门必须是架构中的中心或部门，当前可选：'
                            + '/'.join(sorted(_dept_names())))
    if status not in ALLOWED_STATUSES:
        raise HTTPException(400, '状态必须是 ' + '/'.join(ALLOWED_STATUSES) + ' 之一')


class BoardReorderReq(BaseModel):
    order: list = []             # 完整的看板顺序（board_id 列表，拖拽后前端全量上报）


@app.post('/api/boards/reorder')
def reorder_board(req: BoardReorderReq, username: str = Depends(require_auth), request: Request = None):
    """看板拖拽排序（2026-11-09 #101）：个人级布局固化。

    · 需求口径：排序是**个人层面**的设置，不影响其他用户；
      默认按**超级管理员的布局**（boards.sort）展示；用户拖拽后把
      该用户的完整顺序固化到 user_board_sorts，后续以个人布局为准。
    · 超级管理员的拖拽 = 更新全局默认布局 boards.sort（「默认按超管布局」
      的落点——超管调整的即默认布局，未个人化的用户随之看到新默认；
      已固化个人布局的用户不受影响）。
    · order 里未包含的看板（新登记等）：按默认布局顺序追加在尾部，
      永远可见不丢失。筛选状态下前端仍上报**全量顺序**（拖拽项按目标
      项在完整列表中的位置落位），筛选只影响看到哪些行，不影响排序结果。
    """
    order = [str(x) for x in (req.order or [])]
    if not order:
        raise HTTPException(400, 'order 不能为空')
    if len(set(order)) != len(order):
        raise HTTPException(400, 'order 中存在重复看板')
    all_ids = [r['board_id'] for r in dbq('SELECT board_id FROM boards')]
    unknown = [x for x in order if x not in all_ids]
    if unknown:
        raise HTTPException(404, '看板不存在或未登记元数据: %s' % ','.join(unknown[:3]))
    rest = [b for b in all_ids if b not in order]      # 未上报的看板 → 尾部追加
    full = order + rest

    if username == SUPER_ADMIN:
        # 超管：更新全局默认布局 boards.sort
        for idx, bid in enumerate(full):
            dbe('UPDATE boards SET sort=? WHERE board_id=?', (idx, bid))
        audit_log(username, client_ip(request), 'update', '看板排序',
                  f'超级管理员更新默认看板布局（{len(order)} 个看板）', 'success')
        return {'ok': True, 'scope': 'default'}
    # 普通用户：固化个人布局（整表重写，保证与上报顺序完全一致）
    dbe('DELETE FROM user_board_sorts WHERE username=?', (username,))
    for idx, bid in enumerate(order):
        dbe('INSERT INTO user_board_sorts (username, board_id, pos) VALUES (?,?,?)',
            (username, bid, idx))
    audit_log(username, client_ip(request), 'update', '看板排序',
              f'固化个人看板布局（{len(order)} 个看板）', 'success')
    return {'ok': True, 'scope': 'personal'}


@app.get('/api/boards')
def list_boards(username: str = Depends(require_auth), include_archived: int = 0):
    """看板管理列表：真实看板（boards ∪ cards 派生）+ 卡片数 + 关联配置。
    看板管理功能直接作用于当前在用的真实看板，通过 board_id 与 board_config 关联。

    可见性：管理员返回全部看板；普通用户只返回其架构授权范围内的看板
    （与 /api/me 的看板集合一致，避免「前端只隐藏、后端仍全量下发」）。

    ⚠️ 「所属板块年份」展示位已下线（#206 2026-11-20 用户需求：看板本身不设定
       年份，年份在板块层）→ 列表改展示「看板创建人」（boards.creator）。
    """
    boards = _all_boards()
    visible, cols_perm = user_allowed(username, include_archived=bool(include_archived))
    if visible is not None:
        boards = [b for b in boards if b['board_id'] in visible]
    # #205ad：默认（include_archived=0）剔除封存看板 —— 管理员的 visible=None
    # 不会过滤，这里显式剔除；include_archived=1（看板管理页）保留并下发 archived 标记
    _arch_set = _archived_board_ids()
    if not include_archived and _arch_set:
        boards = [b for b in boards if b['board_id'] not in _arch_set]
    # #205ad-bis：can_archive 能力位的判定基础（非管理员才需要算负责范围）
    _arch_scope_set = set() if (username == SUPER_ADMIN or is_admin(username))         else _arch_scope_nodes(dbq, username)
    # 【看板管理】列表 = 可见看板 ∪ **可管理看板**（2026-11-03）
    # ⚠️ 原因：负责人 = 管理权，但**不放大可见性** →
    #    若某人只靠「负责人」身份拿到管理权，他负责的看板可能不在可见集里，
    #    列表里就没有它 → 无法配置自己负责的看板。
    #    这里补上**管理范围内**的看板，不改变任何读接口的可见性口径。
    _managed_extra = set()
    if not is_admin(username):
        _managed_extra = {b['board_id'] for b in boards
                          if board_owner(b['board_id']) == username}
        for _b in _all_boards():
            _bid = _b['board_id']
            if _bid in _managed_extra:
                continue
            if perm_check_pass(username, perm_chain(board_id=_bid),
                               OP_UPDATE, LV_BOARD_OWNER):
                _managed_extra.add(_bid)
        if _managed_extra:
            _known = {b['board_id'] for b in boards}
            boards = boards + [b for b in _all_boards() if b['board_id'] in _managed_extra
                               and b['board_id'] not in _known]
    # 个人看板排序（#101）：看板管理列表按当前用户布局展示
    boards = _apply_board_order(boards, username)
    # 卡片数：**必须按当前账号的可见范围统计**（看板级 + 板块级两级权限）。
    # ⚠️ 此前直接对 cards 表 GROUP BY 统计 → 只做了看板级过滤，
    #    板块级白名单（allowed_columns）收窄后的板块，其事项仍被计入
    #    → 「看板管理」里显示的卡片数与用户实际能看到的条数对不上（实测 6 vs 2）。
    #    口径统一：与 /api/cards 的可见集合完全一致。
    counts = defaultdict(int)
    for r in filter_rows(dbq('SELECT board_id, column_id FROM cards WHERE deleted=0'),
                          visible, cols_perm):
        counts[r['board_id']] += 1
    # 【板块年份】字段已下线（#206 用户需求：看板本身不设定年份，年份在板块层）——
    # 列表改展示「看板创建人」（boards.creator，迁移时从审计日志/owner 回填）
    cfgs = {}
    for r in dbq('SELECT id, board_id, dept, dept_node_id, status, remark, collab_depts, created_at'
                 ' FROM board_config'):
        cfgs[r['board_id']] = dict(r)
    # 看板负责人与参与人 —— 供【看板管理】配置与展示。
    # ⚠️ 2026-11-04 恢复参与人下发：人员选择层级约束要求「板块的负责人与参与人
    #    从所属看板的负责人与参与人中选」，前端需要读到看板的参与人名单。
    acl = {}
    for r in dbq('SELECT board_id, owner, participants FROM boards'):
        d = dict(r)
        acl[d['board_id']] = {'owner': d.get('owner', ''),
                              'participants': d.get('participants', '') or ''}
    # T-267i239：看板属性【常规/专项】跟随绑定小组类型（常规小组=常规，专项小组=专项）
    _wg_type = {}
    for r in dbq("SELECT wg_id, node_type FROM org_nodes WHERE node_type IN ('group','special') AND IFNULL(deleted,0)=0"):
        _wg_type.setdefault(r['wg_id'], r['node_type'])
    _bound_attr = {}
    for r in dbq("SELECT id, boards FROM workgroups WHERE IFNULL(boards,'')<>'' AND boards<>'*'"):
        _t = _wg_type.get(r['id'])
        if not _t:
            continue
        for _bid in [x.strip() for x in (r['boards'] or '').split(',') if x.strip()]:
            _bound_attr.setdefault(_bid, '专项' if _t == 'special' else '常规')
    out = []
    for b in boards:
        bid = b['board_id']
        c = cfgs.get(bid, {})
        a = acl.get(bid, {'owner': ''})
        out.append({
            'board_id': bid,
            'archived': 1 if bid in _arch_set else 0,
            'archived_at': b.get('archived_at') or '',
            'archived_by': b.get('archived_by') or '',
            'board_name': b['board_name'],
            'card_count': counts.get(bid, 0),
            'config_id': c.get('id'),
            'creator': b.get('creator') or '',   # #206 看板创建人（替代原「板块年份」展示位）
            'dept': c.get('dept', ''),
            'dept_node_id': c.get('dept_node_id', 0) or 0,
            'status': c.get('status', ''),
            'remark': c.get('remark', ''),
            'collab_depts': c.get('collab_depts', '') or '',
            'owner': a.get('owner', ''),
            'participants': a.get('participants', ''),
            'attr': _bound_attr.get(bid, ''),   # T-267i239：常规 / 专项（跟随绑定小组；未绑定为空）
            # 该账号是否为该看板的负责人（决定能否修改该看板基本信息）
            'is_owner': a.get('owner', '') == username,
        })
    # 逐看板给出「可配置能力」（2026-11-03）
    # ⚠️ 前端按这个渲染：能改基本信息 / 能改负责人 / 完全不可动。
    #    判定走 perm.py 的 can_do，与后端写接口的门槛**完全一致**。
    for item in out:
        bid = item['board_id']
        chain = perm_chain(board_id=bid)
        lv = perm_level_of(username, chain)
        item['perm_level'] = lv
        item['perm_role'] = ROLE_NAMES.get(lv, '无权限')
        can_update = perm_check_pass(username, chain, OP_UPDATE, LV_BOARD_OWNER)
        can_assign = perm_check_pass(username, chain, OP_ASSIGN_OWNER, LV_BOARD_OWNER,
                                      min_level=LV_ARCH_OWNER)
        # #205ad-bis-2：封存看板配置编辑一并锁定 → 能力位置 False（前端表单只读 +
        # 保存按钮不渲染；后端 PUT 端点另有 403 硬拦截）
        item['can_edit'] = can_update and not item['archived']
        item['can_assign_owner'] = can_assign and not item['archived']
        # can_delete = 能否**删除看板本身**（2026-11-04：删除配置已下线）
        #   min_level 显式给 LV_BOARD_OWNER → 与 DELETE /api/boards/{id} 的后端校验完全同口径。
        item['can_delete'] = perm_check_pass(username, chain, OP_DELETE, LV_BOARD_OWNER,
                                             min_level=LV_BOARD_OWNER)
        # can_archive = 能否封存/启用该看板（#205ad；#205ad-bis 收窄为看板级能力位）：
        #   管理员/超管恒 True；架构负责人 = 看板归属部门在其负责范围内；
        #   未配置归属部门 → 仅管理员/超管。与 archive 端点后端校验**完全同口径**。
        _an = (cfgs.get(bid, {}) or {}).get('dept_node_id') or 0
        if username == SUPER_ADMIN or is_admin(username):
            item['can_archive'] = True
        elif not _an:
            item['can_archive'] = False
        else:
            item['can_archive'] = _an in _arch_scope_set
    # 归属部门选项：附 can_assign 能力位（#206 归属部门设置分级权限，与写端点同口径）——
    # 前端新建看板/编辑归属部门的下拉按此禁用越权选项
    _depts = []
    for d in _dept_options():
        _depts.append({**d, 'can_assign': _can_assign_board_dept(username, d['id'])})
    return {'boards': out, 'depts': _depts}

@app.get('/api/board-config')
def list_board_config(username: str = Depends(require_auth)):
    """看板配置列表（含关联看板名称），按部门、属性排序。
    普通用户只返回其可见看板的配置（与看板列表口径一致）。
    ⚠️ 配置里**没有年份** —— 归属年份在板块层（board_columns.year）。"""
    rows = dbq('''SELECT c.id, c.board_id, c.dept, c.status, c.remark, c.collab_depts, c.created_at,
                        COALESCE(b.board_name, '') AS board_name
                 FROM board_config c
                 LEFT JOIN boards b ON b.board_id = c.board_id
                 ORDER BY c.dept, c.id''')
    visible, _cols = user_allowed(username)
    if visible is not None:
        rows = [r for r in rows if r['board_id'] in visible]
    return {'items': [dict(r) for r in rows]}

@app.post('/api/board-config')
def create_board_config(req: BoardConfigReq, username: str = Depends(require_auth), request: Request = None):
    """为真实看板登记配置。每个看板仅一条配置。
    归属年份不在这里配置 —— 请在板块层设置（每个板块绑定唯一归属年份）。

    权限（2026-11-02）：**管理员，或该看板的负责人**。
    负责人 = 看板管理权（可改本看板的基本信息），见 is_board_manager()。
    """
    bid = (req.board_id or '').strip()
    if not bid:
        raise HTTPException(400, '必须选择关联看板')
    if not dbq('SELECT 1 FROM boards WHERE board_id=?', (bid,)) and \
       not dbq('SELECT 1 FROM cards WHERE board_id=? AND deleted=0', (bid,)):
        raise HTTPException(404, '关联看板不存在')
    # 分级权限（2026-11-02）：修改看板基本信息 = 看板负责人及以上
    perm_check(username, perm_chain(board_id=bid), OP_UPDATE, LV_BOARD_OWNER, 'board:' + bid)
    status = (req.status or '启用').strip(); remark = (req.remark or '').strip()
    dept_node_id, dept, _is_center = _resolve_dept_node(req.dept, req.dept_node_id)
    if not dept:
        raise HTTPException(400, '归属部门必填')
    _validate_board_config(dept, status)
    # #206 归属部门设置分级权限（新建配置 = 首次设定归属，一律校验）
    if not _can_assign_board_dept(username, dept_node_id):
        raise HTTPException(403, '你无权将看板归属到「%s」（仅超级管理员/管理员/该部门负责人可设置；财务中心仅中心负责人/总经理/管理员）' % dept)
    collab_str = _clean_collab_depts(dept_node_id, req.collab_depts if _is_center else []) or ''
    if dbq('SELECT 1 FROM board_config WHERE board_id=?', (bid,)):
        raise HTTPException(409, '该看板已存在配置，请勿重复添加')
    try:
        dbe('INSERT INTO board_config (board_id, dept, dept_node_id, status, remark, collab_depts)'
            ' VALUES (?,?,?,?,?,?)',
            (bid, dept, dept_node_id, status, remark, collab_str))
    except sqlite3.IntegrityError:
        raise HTTPException(409, '该看板已存在配置')
    audit_log(username, client_ip(request), 'board_config_create', f'{bid}/{dept}',
              f'状态={status}', 'success')
    return {'ok': True}

# ---------------- API：ACL 配置（负责人 / 参与人）----------------
class AclReq(BaseModel):
    """负责人配置请求：owner = 负责人账号（单选）。

    2026-11-04：participants（参与人）**恢复使用** —— 人员选择层级约束要求
       「板块的负责人与参与人从所属看板的负责人与参与人中选」，看板需要
       维护自己的参与人名单作为板块的选人池。
       2026-11-05：**取消负责人与参与人的互斥** —— 负责人可同为参与人。
    """
    owner: str = ''
    # 参与人兼容两种入参：逗号串（前端 saveBoardAcl）或列表（旧客户端）——
    # _norm_acl_participants 内部都会归一（2026-11-04：此前写死 List[str]，
    # 前端传逗号串直接 422）
    participants: Union[str, List[str]] = []


def _norm_acl_owner(v: str) -> str:
    """负责人归一：必须是**已存在的登录账号**，否则拒绝（避免写了永远匹配不上的值）"""
    o = (v or '').strip()
    if not o:
        return ''
    if not dbq('SELECT 1 FROM users WHERE username=? LIMIT 1', (o,)):
        raise HTTPException(400, f'负责人账号「{o}」不存在')
    return o


def _norm_acl_participants(items) -> str:
    """参与人归一：去空白、去重、剔除不存在的账号 → 逗号分隔串

    ⚠️ 参与人存**账号**（与 boards.owner 同口径）；
       事项层的历史存量是**姓名**（cards.cc）—— 判定内核按双口径匹配，
       写入时统一用账号。
    """
    # ⚠️ 入参可能是**列表**（AclReq.participants）或**逗号分隔字符串**
    #   （ColumnUpdate.participants）→ 先统一拆成列表，避免逐字符迭代。
    if isinstance(items, str):
        items = [x for x in re.split(r'[,;、]', items)]
    out, seen = [], set()
    for x in (items or []):
        x = (str(x or '')).strip()
        if not x or x in seen:
            continue
        if not dbq('SELECT 1 FROM users WHERE username=? LIMIT 1', (x,)):
            raise HTTPException(400, f'参与人账号「{x}」不存在')
        seen.add(x)
        out.append(x)
    return ','.join(out)


@app.put('/api/boards/{board_id}/acl')
async def set_board_acl(board_id: str, req: AclReq, username: str = Depends(require_writer),
                        request: Request = None):
    """设置看板负责人（仅管理员）。

    语义（2026-11-02 修订）：负责人 = **该看板的管理权** —— 负责人有权修改
    该看板的基本信息（归属部门 / 属性 / 状态 / 备注），**不影响谁能看到这个看板**
    （可见性统一由【架构管理】的看板绑定决定）。
    传空 owner = 撤销负责人。
    """
    bid = (board_id or '').strip()
    if not dbq('SELECT 1 FROM boards WHERE board_id=? LIMIT 1', (bid,)):
        raise HTTPException(404, '看板不存在')
    _ensure_board_not_archived(bid)   # #205ad-bis-2：封存看板锁定负责人/参与人变更
    # 分级权限（2026-11-02）：指派看板负责人 = 架构负责人及以上
    # ⚠️ 权限校验必须在认锁之前 —— 否则 403 后锁泄漏（持有到超时，挡住真正在编辑的人）
    perm_check(username, perm_chain(board_id=bid), OP_ASSIGN_OWNER, LV_BOARD_OWNER,
               'board:' + bid, min_level=LV_ARCH_OWNER)
    # 编辑锁（2026-11-12）：看板编辑弹窗开锁，key = board:<board_id>
    _lk = 'board:' + bid
    _fresh = _lock_oneshot(_lk, username, '看板', '设置负责人')
    owner = _norm_acl_owner(req.owner)
    # T-267i238（用户 2026-12-08）：看板负责人 = 绑定小组组长（自动派生）——
    #   已绑定小组时忽略请求里的 owner，直接取该组组长；未绑定小组保持原口径（兼容存量）。
    _bind_g = _board_group_node(bid)
    if _bind_g:
        _bind_leader = _board_group_leader(_bind_g['id'])
        owner = (_bind_leader['account'] if _bind_leader else '') or ''
    # T-267i184（用户 2026-12-07）：部门长不得兼任自己架构下看板的负责人（事项除外）
    #   ⚠️ 必须在「部门池剔除」之前判断 —— 否则会先被静默剔除（owner 变空），用户看不到原因
    if owner and not _bind_g:
        _dh_board_msg = _dept_head_board_error(bid, owner)
        if _dh_board_msg:
            if _fresh:
                _lock_release(_lk, username)
            raise HTTPException(400, _dh_board_msg)
    # 部门约束（2026-11-12）+ 范围剔除（2026-11-17 用户要求：写入直接除名而非 400）：
    # 负责人不属于归属部门 → 剔除为空（响应带回 removed）
    _removed_owner = []
    _pool = _board_allowed_accounts(bid)   # #205q：并入协同部门成员
    if _pool is not None and owner and owner not in _pool and not _bind_g:
        _removed_owner = [owner]
        owner = ''
    # 2026-11-04 恢复：参与人字段重新启用（人员选择层级约束 —— 板块的选人池
    # 来自所属看板的负责人与参与人），不再随负责人保存清空。
    # T-267i163（2026-12-05 用户口径，取代 2026-11-05 的「可同为参与人」）：
    # 负责人自动从参与人除名（静默执行，无提示）；组件 _excl_owner_pair 统一实现。
    _row = dbq('SELECT participants FROM boards WHERE board_id=?', (bid,))
    parts = ((_row[0]['participants'] if _row else '') or '')
    owner, parts = _excl_owner_pair(owner, parts, ',')
    dbe('UPDATE boards SET owner=?, participants=? WHERE board_id=?', (owner, parts, bid))
    audit_log(username, client_ip(request), 'board_acl', f'看板 {bid}',
              f'设置看板负责人：{owner or "(无)"}'
              + (f'（剔除超范围 {len(_removed_owner)} 人）' if _removed_owner else ''), 'success')
    await ws_mgr.broadcast({'type': 'card_update', 'card_id': '*', 'by': username})
    if _fresh:
        _lock_release(_lk, username)
    return {'ok': True, 'board_id': bid, 'owner': owner, 'participants': parts,
            'removed': _account_names(_removed_owner)}


@app.put('/api/boards/{board_id}/participants')
async def set_board_participants(board_id: str, req: AclReq, username: str = Depends(require_writer),
                                 request: Request = None):
    # 指派看板参与人（仅管理员）。
    # ⚠️ 看板参与人 = 该看板的**协作者**：可修改自己参与的事项与板块的可见内容，
    #    但**无增删与指派权限**（见 perm.py 的 OP_MIN_LEVEL）。
    bid = (board_id or '').strip()
    if not dbq('SELECT 1 FROM boards WHERE board_id=? LIMIT 1', (bid,)):
        raise HTTPException(404, '看板不存在')
    # 权限校验先于认锁（同 set_board_acl：403 后不得泄漏锁）
    perm_check(username, perm_chain(board_id=bid), OP_ASSIGN_PARTICIPANT,
               LV_BOARD_OWNER, 'board:' + bid, min_level=LV_BOARD_OWNER)
    # 编辑锁（2026-11-12 补缺）：看板配置纳入看板锁
    _lk = 'board:' + bid
    _fresh = _lock_oneshot(_lk, username, '看板', '设置参与人')
    parts = _norm_acl_participants(req.participants)
    # T-267i238（用户 2026-12-08）：看板参与人**只能从绑定小组的组员中选择**；
    #   未绑定小组 → 不提供选择入口（前端禁用），此处**保持原名单不动**（避免存量看板被误清）。
    _removed_parts = []
    _g = _board_group_node(bid)
    if _g:
        _members = set(_board_group_members(_g['id']))
        # T-267i279（用户 2026-12-10「若为专项，则参与人锁定小组成员」）：
        #   绑定**专项小组**的看板 → 参与人恒等于该组全部组员（不接受前端传值），
        #   避免专项看板参与人被逐个删改后与小组脱节。
        if (_g.get('node_type') or '') == 'special':
            _kept, _removed_parts = _filter_acl_accounts(sorted(_members), _members)
        else:
            _kept, _removed_parts = _filter_acl_accounts([x for x in parts.split(',') if x.strip()], _members)
        parts = ','.join(_kept)
    else:
        _cur = dbq('SELECT participants FROM boards WHERE board_id=?', (bid,))
        parts = ((_cur[0]['participants'] if _cur else '') or '')   # 未绑定：原样保留
    # T-267i163：参与人名单自动剔除当前负责人（负责人已在负责人一栏，静默）
    _bow = dbq('SELECT owner FROM boards WHERE board_id=?', (bid,))
    parts = _excl_owner_from_parts((_bow[0]['owner'] if _bow else '') or '', parts, ',')
    dbe('UPDATE boards SET participants=? WHERE board_id=?', (parts, bid))
    audit_log(username, client_ip(request), 'board_participants', f'看板 {bid}',
              f'设置看板参与人：{parts or "(无)"}'
              + (f'（剔除超范围 {len(_removed_parts)} 人）' if _removed_parts else ''), 'success')
    if _fresh:
        _lock_release(_lk, username)
    return {'ok': True, 'board_id': bid, 'participants': parts,
            'removed': _account_names(_removed_parts)}


class BoardRenameReq(BaseModel):
    board_name: str = ''


# ==================== T-267i238：看板绑定小组 / 跨组协同邀请 ====================

def _collab_board_or_404(bid):
    if not dbq('SELECT 1 FROM boards WHERE board_id=? LIMIT 1', (bid,)):
        raise HTTPException(404, '看板不存在')


@app.get('/api/boards/{board_id}/group_info')
def board_group_info(board_id: str, username: str = Depends(require_auth)):
    """看板编辑弹窗数据：绑定小组 + 组长（负责人）+ 组员池 + 跨组协同 / 待审批邀请。"""
    bid = (board_id or '').strip()
    _collab_board_or_404(bid)
    g = _board_group_node(bid)
    leader = _board_group_leader(g['id']) if g else None
    members = _board_group_members(g['id']) if g else {}
    collab = _board_collab_accounts(bid)
    pending = [dict(r) for r in dbq(
        """SELECT id, invitee, leader, inviter, status_invitee, status_leader, created_at
           FROM board_collab_invites WHERE board_id=?
             AND (status_invitee='pending' OR status_leader='pending') ORDER BY id DESC""", (bid,))]
    for p in pending:
        p['invitee_name'] = _account_member_name(p['invitee'])
        p['leader_name'] = _account_member_name(p['leader']) if p['leader'] else ''
    return {'board_id': bid,
            'bound_group': ({'node_id': g['id'], 'name': g['name'],
                             'node_type': g.get('node_type') or 'group',
                             'attr': ('专项' if (g.get('node_type') == 'special') else '常规')} if g else None),
            'leader': ({'account': leader['account'], 'name': leader['name']} if leader else None),
            'members': [{'account': k, 'name': v} for k, v in members.items()],
            'collab': [{'account': a, 'name': _account_member_name(a)} for a in collab],
            'pending': pending}


class CollabInviteReq(BaseModel):
    accounts: str = ''


@app.post('/api/boards/{board_id}/collab/invite')
async def board_collab_invite(board_id: str, req: CollabInviteReq,
                              username: str = Depends(require_writer), request: Request = None):
    """发起跨组协同邀请：给被邀请人 + 其组长各发一条通知，**双方都同意**后才加入协同名单。"""
    bid = (board_id or '').strip()
    _collab_board_or_404(bid)
    _ensure_board_not_archived(bid)
    perm_check(username, perm_chain(board_id=bid), OP_ASSIGN_PARTICIPANT,
               LV_BOARD_OWNER, 'board:' + bid, min_level=LV_BOARD_OWNER)
    g = _board_group_node(bid)
    if not g:
        raise HTTPException(400, '看板未绑定小组，不能邀请跨组协同人员')
    if g.get('node_type') == 'special':
        raise HTTPException(400, '看板绑定的是专项小组，无需跨组协同')
    members = set(_board_group_members(g['id']))
    collab = set(_board_collab_accounts(bid))
    pool = _board_dept_pool_accounts(bid)   # 本部门架构池（None=不限）
    accounts = [a.strip() for a in (req.accounts or '').replace('；', ',').split(',') if a.strip()]
    if not accounts:
        raise HTTPException(400, '请先选择要邀请的人员')
    created, skipped, detail = [], [], []
    for acc in accounts:
        _nm = _account_member_name(acc)
        # T-267i244-bis：跳过要说明原因（否则前端清空勾选后「人凭空消失」，像是邀请没发出去）
        if acc in members:
            skipped.append(acc); detail.append({'account': acc, 'name': _nm, 'reason': '本组组员'}); continue
        if acc in collab:
            skipped.append(acc); detail.append({'account': acc, 'name': _nm, 'reason': '已在协同中'}); continue
        if pool is not None and acc not in pool:
            raise HTTPException(400, '只能邀请本部门架构下的人员：' + _nm)
        leader = _board_collab_leader_account(acc)
        if not leader:
            raise HTTPException(400, '该人员没有所在小组组长，无法发起协同邀请：' + _nm)
        dup = dbq("""SELECT id FROM board_collab_invites WHERE board_id=? AND invitee=?
                     AND (status_invitee='pending' OR status_leader='pending')""", (bid, acc))
        if dup:
            skipped.append(acc); detail.append({'account': acc, 'name': _nm, 'reason': '已有待审批邀请'}); continue
        dbe("""INSERT INTO board_collab_invites (board_id, invitee, leader, inviter, status_invitee,
                  status_leader, created_at, updated_at) VALUES (?,?,?,?, 'pending','pending',?,?)""",
            (bid, acc, leader['account'], username, _wk_now(), _wk_now()))
        iid = dbq('SELECT MAX(id) AS id FROM board_collab_invites')[0]['id']
        bname = (dbq('SELECT board_name FROM boards WHERE board_id=?', (bid,))[0]['board_name']
                 if dbq('SELECT board_name FROM boards WHERE board_id=?', (bid,)) else bid)
        _wk_notify(acc, username, 'board_collab_invite', str(iid),
                   f'{_account_member_name(username)} 邀请你参与看板「{bname}」的跨组协同，需你同意')
        _wk_notify(leader['account'], username, 'board_collab_invite', str(iid),
                   f'{_account_member_name(username)} 邀请你的组员 {_account_member_name(acc)} 参与看板「{bname}」的跨组协同，需你同意')
        created.append(acc)
    audit_log(username, client_ip(request), 'board_collab_invite', f'看板 {bid}',
              f'发起跨组协同邀请：{",".join(created) or "(无)"}' + (f'；跳过 {len(skipped)} 人' if skipped else ''),
              'success')
    await ws_mgr.broadcast({'type': 'board_collab', 'board_id': bid, 'by': username})
    return {'ok': True, 'created': created, 'skipped': skipped, 'skipped_detail': detail}


class CollabDecideReq(BaseModel):
    invite_id: int = 0
    action: str = ''          # approve / reject


@app.post('/api/boards/{board_id}/collab/decide')
async def board_collab_decide(board_id: str, req: CollabDecideReq,
                        username: str = Depends(require_auth), request: Request = None):
    """审批协同邀请：被邀请人 / 其组长各自审批；双方都通过 → 加入跨组协同名单。"""
    bid = (board_id or '').strip()
    _collab_board_or_404(bid)
    rows = dbq('SELECT * FROM board_collab_invites WHERE id=? AND board_id=?', (int(req.invite_id or 0), bid))
    if not rows:
        raise HTTPException(404, '邀请不存在')
    inv = dict(rows[0])
    action = (req.action or '').strip()
    if action not in ('approve', 'reject'):
        raise HTTPException(400, '操作无效')
    st = 'approved' if action == 'approve' else 'rejected'
    acted = ''
    if username == inv['invitee'] and inv['status_invitee'] == 'pending':
        dbe('UPDATE board_collab_invites SET status_invitee=?, updated_at=? WHERE id=?', (st, _wk_now(), inv['id']))
        acted = 'invitee'
    if inv['leader'] and username == inv['leader'] and inv['status_leader'] == 'pending':
        dbe('UPDATE board_collab_invites SET status_leader=?, updated_at=? WHERE id=?', (st, _wk_now(), inv['id']))
        acted = acted or 'leader'
    if not acted:
        raise HTTPException(403, '你不是该邀请的被邀请人或其组长，或该环节已处理')
    # 任一方拒绝 → 邀请整体终止（另一方的待办也关闭，不再显示同意/拒绝）
    if st == 'rejected':
        dbe("""UPDATE board_collab_invites SET status_invitee='rejected', status_leader='rejected',
                      updated_at=? WHERE id=?""", (_wk_now(), inv['id']))
    cur = dict(dbq('SELECT * FROM board_collab_invites WHERE id=?', (inv['id'],))[0])
    _brow = dbq('SELECT board_name FROM boards WHERE board_id=?', (bid,))
    _bname = (_brow[0]['board_name'] if _brow else bid) or bid
    _invitee_nm = _account_member_name(cur['invitee'])
    added = False
    if cur['status_invitee'] == 'approved' and cur['status_leader'] == 'approved':
        collab = _board_collab_accounts(bid)
        if cur['invitee'] not in collab:
            collab.append(cur['invitee'])
            dbe('UPDATE boards SET collab_accounts=? WHERE board_id=?', (','.join(collab), bid))
            added = True
        _wk_notify(cur['inviter'], username, 'board_collab_invite',
                   str(cur['id']), f'{_invitee_nm} 的跨组协同邀请已双方同意，已加入看板协同',
                   popup=True)   # T-267i244：结果需弹窗提示邀请人
        # T-267i244：另一方（被邀请人 / 组长）也收到「已生效」结果，登录即弹窗
        for _who in {cur['invitee'], cur['leader']} - {username, cur['inviter'], ''}:
            _wk_notify(_who, username, 'board_collab_invite', str(cur['id']),
                       f'看板「{_bname}」的跨组协同邀请已双方同意，{_invitee_nm} 已加入协同',
                       popup=True)
    elif 'rejected' in (cur['status_invitee'], cur['status_leader']):
        _wk_notify(cur['inviter'], username, 'board_collab_invite',
                   str(cur['id']), f'{_invitee_nm} 的跨组协同邀请被拒绝',
                   popup=True)
        # T-267i244：另一方也收到「已终止」结果
        for _who in {cur['invitee'], cur['leader']} - {username, cur['inviter'], ''}:
            _wk_notify(_who, username, 'board_collab_invite', str(cur['id']),
                       f'看板「{_bname}」的跨组协同邀请已被拒绝，邀请终止',
                       popup=True)
    audit_log(username, client_ip(request), 'board_collab_decide', f'看板 {bid}',
              f'审批协同邀请 #{inv["id"]}（{acted}）：{action}' + ('；已加入协同' if added else ''), 'success')
    # T-267i244-bis：审批结果广播 —— 开着该看板编辑弹窗的人（邀请人/负责人）实时刷新，
    #   否则「待审批」消失后人员要等下次打开才出现在协同名单里，看起来像「人消失了」
    await ws_mgr.broadcast({'type': 'board_collab', 'board_id': bid, 'by': username})
    return {'ok': True, 'invite': cur, 'added': added}


class CollabRemoveReq(BaseModel):
    account: str = ''


@app.post('/api/boards/{board_id}/collab/remove')
async def board_collab_remove(board_id: str, req: CollabRemoveReq,
                              username: str = Depends(require_writer), request: Request = None):
    """移除跨组协同人员（看板负责人及以上）。"""
    bid = (board_id or '').strip()
    _collab_board_or_404(bid)
    perm_check(username, perm_chain(board_id=bid), OP_ASSIGN_PARTICIPANT,
               LV_BOARD_OWNER, 'board:' + bid, min_level=LV_BOARD_OWNER)
    acc = (req.account or '').strip()
    collab = [a for a in _board_collab_accounts(bid) if a != acc]
    dbe('UPDATE boards SET collab_accounts=? WHERE board_id=?', (','.join(collab), bid))
    audit_log(username, client_ip(request), 'board_collab_remove', f'看板 {bid}',
              f'移除跨组协同：{_account_member_name(acc)}', 'success')
    return {'ok': True, 'collab': collab}


@app.put('/api/boards/{board_id}/rename')
async def rename_board(board_id: str, req: BoardRenameReq, username: str = Depends(require_auth),
                       request: Request = None):
    """看板改名（2026-11-10 #124：编辑看板配置界面可直接改名称）。

    权限：与修改看板基本信息同口径 —— 看板负责人及以上（OP_UPDATE / LV_BOARD_OWNER）。
    同步 cards 冗余字段 board_name（导出/展示口径），并广播刷新其他客户端目录。
    """
    # T-267i102：字数限制（前后端同源）
    text_check_field('board_name', req.board_name)
    bid = (board_id or '').strip()
    name = (req.board_name or '').strip()
    if not name:
        raise HTTPException(400, '看板名称不能为空')
    # T-267i102：原硬编码 ≤100 已由 text_check_field('board_name') 接管（注册表默认同为 100）
    if not dbq('SELECT 1 FROM boards WHERE board_id=? LIMIT 1', (bid,)):
        raise HTTPException(404, '看板不存在')
    # 编辑锁（2026-11-12 补缺）：看板改名纳入看板锁
    _lk = 'board:' + bid
    _fresh = _lock_oneshot(_lk, username, '看板', '改名')
    perm_check(username, perm_chain(board_id=bid), OP_UPDATE, LV_BOARD_OWNER, 'board:' + bid)
    old = dbq('SELECT board_name FROM boards WHERE board_id=?', (bid,))
    old_name = old[0]['board_name'] if old else ''
    if name == old_name:
        if _fresh:
            _lock_release(_lk, username)
        return {'ok': True, 'board_id': bid, 'board_name': name, 'changed': False}
    dbe('UPDATE boards SET board_name=? WHERE board_id=?', (name, bid))
    # cards 冗余的 board_name 一并同步（新建事项时后端会按 boards 表回填新名，
    # 存量数据靠这里对齐，避免「改了名、旧事项还挂旧看板名」）
    dbe('UPDATE cards SET board_name=? WHERE board_id=?', (name, bid))
    audit_log(username, client_ip(request), 'board_rename', f'看板 {bid}',
              f'看板改名：「{old_name}」→「{name}」', 'success')
    await ws_mgr.broadcast({'type': 'card_update', 'card_id': '*', 'by': username})
    if _fresh:
        _lock_release(_lk, username)
    return {'ok': True, 'board_id': bid, 'board_name': name, 'changed': True}


@app.put('/api/columns/{col_key:path}/participants')
async def set_column_participants(col_key: str, req: AclReq, username: str = Depends(require_writer),
                                  request: Request = None):
    # 指派板块参与人（仅管理员 / 板块负责人）。
    key = col_key or ''
    row = dbq('SELECT board_id, column_id FROM board_columns WHERE col_key=? LIMIT 1', (key,))
    if not row:
        raise HTTPException(404, '板块不存在')
    # 编辑锁（2026-11-12 补缺）：板块配置纳入板块锁
    _lk = 'column:' + key
    _fresh = _lock_oneshot(_lk, username, '板块', '设置参与人')
    perm_check(username, perm_chain(board_id=row[0]['board_id'], column_id=row[0]['column_id']),
               OP_ASSIGN_PARTICIPANT, LV_COLUMN_OWNER, 'column:' + key, min_level=LV_COLUMN_OWNER)
    parts = _norm_acl_participants(req.participants)
    # 范围剔除（2026-11-17 用户要求）：板块参与人候选 = 上级看板负责人+参与人，
    # 池外直接除名（响应带回 removed）
    _allowed = _column_allowed_accounts(row[0]['board_id'], username)
    _kept, _removed_parts = _filter_acl_accounts(parts.split(','), _allowed)
    parts = ','.join(_kept)
    # T-267i163：板块参与人自动剔除当前负责人（静默）
    _cow = dbq('SELECT owner FROM board_columns WHERE col_key=?', (key,))
    parts = _excl_owner_from_parts((_cow[0]['owner'] if _cow else '') or '', parts, ',')
    dbe('UPDATE board_columns SET participants=? WHERE col_key=?', (parts, key))
    audit_log(username, client_ip(request), 'column_participants', f'板块 {key}',
              f'设置板块参与人：{parts or "(无)"}'
              + (f'（剔除超范围 {len(_removed_parts)} 人）' if _removed_parts else ''), 'success')
    if _fresh:
        _lock_release(_lk, username)
    return {'ok': True, 'col_key': key, 'participants': parts,
            'removed': _account_names(_removed_parts)}


@app.put('/api/cards/{card_id}/participants')
async def set_card_participants(card_id: str, req: AclReq, username: str = Depends(require_writer),
                                request: Request = None):
    # T-239：综合追加人员（无原生身份）仅可查看与评论 —— 数据变更护栏
    if _syn_write_denied(username, card_id=card_id):
        raise HTTPException(403, '综合看板追加人员仅可查看与评论，如需编辑请联系负责人或管理员')
    # 指派事项参与人（事项负责人及以上）。
    # 参与人 = 可修改该事项的**可见内容**，但无增删与指派权限。
    row = dbq('SELECT board_id, column_id, column_name, parent_id FROM cards WHERE card_id=? AND deleted=0', (card_id,))
    if not row:
        raise HTTPException(404, '事项不存在或已删除')
    # 编辑锁（2026-11-12 补缺）：参与人是事项的可编辑内容，纳入事项锁
    _fresh = _lock_oneshot(card_id, username, '卡片', '设置参与人')
    perm_check(username, perm_chain(card_id=card_id),
               OP_ASSIGN_PARTICIPANT, LV_CARD_OWNER, 'card:' + card_id)
    # cards 层专属归一（2026-11-17）：cards.cc 存**姓名**（';' 分隔），
    # 不能复用 _norm_acl_participants（那是 boards/board_columns 的**账号**语义，
    # 强校验 users 存在性 → 姓名输入会 400）。这里按 , ; 、 拆分，逐项尝试
    # 「账号 → 姓名」映射（team_members 绑定账号），无映射则原样保留（兼容直接传姓名），
    # 去重后交由下方池过滤剔除越界项。
    _nm_pre = _account_name_map()
    _raw_items = re.split(r'[,;、]', req.participants) if isinstance(req.participants, str) else (req.participants or [])
    parts = ';'.join(dict.fromkeys(
        x.strip() for x in (_nm_pre.get(x.strip(), x.strip()) for x in _raw_items)
        if x.strip()))
    # 范围剔除（2026-11-17 用户要求）：事项参与人候选 = 上级板块（缺省看板）ACL ∩ 部门池；
    # 子事项层级约束：候选 = **父事项**的负责人+参与人（parentCardPool 同口径）。
    # cards.cc 存**姓名**（';' 分隔）→ 输入先归一为姓名（兼容账号输入，经映射再比对），
    # 落库统一 ';' 分隔姓名；池外除名（响应带回 removed）。
    _nm = _account_name_map()
    _vals = [_nm.get(x.strip(), x.strip()) for x in parts.split(';') if x.strip()]
    _pnames = _parent_card_allowed_names(row[0]['parent_id'])
    if _pnames is not None:
        _alw_names = _pnames
    else:
        _alw_cc = _card_allowed_accounts(row[0]['board_id'], row[0]['column_id'],
                                         column_name=row[0]['column_name'])
        _alw_names = None if _alw_cc is None else {_nm.get(a, a) for a in _alw_cc}
    if _alw_names is not None:
        _kept_cc = [x for x in _vals if x in _alw_names]
        _removed_cc = [x for x in _vals if x not in _alw_names]
    else:
        _kept_cc, _removed_cc = _vals, []
    parts = ';'.join(_kept_cc)
    # T-267i163：参与人自动剔除当前负责人（静默，无提示）
    _cow = dbq('SELECT owner FROM cards WHERE card_id=? AND deleted=0', (card_id,))
    parts = _excl_owner_from_parts((_cow[0]['owner'] if _cow else '') or '', parts, ';')
    dbe('UPDATE cards SET cc=? WHERE card_id=? AND deleted=0', (parts, card_id))
    audit_log(username, client_ip(request), 'card_participants', f'事项 {card_id}',
              f'设置事项参与人：{parts or "(无)"}'
              + (f'（剔除超范围 {len(_removed_cc)} 人）' if _removed_cc else ''), 'success')
    await ws_mgr.broadcast({'type': 'card_update', 'card_id': card_id, 'by': username})
    if _fresh:
        _lock_release(card_id, username)
    return {'ok': True, 'card_id': card_id, 'participants': parts,
            'removed': _removed_cc}


@app.put('/api/columns/{col_key:path}/acl')
async def set_column_acl(col_key: str, req: AclReq, username: str = Depends(require_writer),
                         request: Request = None):
    """设置板块负责人（仅管理员）。

    语义：与看板负责人一致 —— 板块负责人 = 该板块的**管理权**，
    不影响板块可见性。配置入口在【板块编辑】弹窗里。
    """
    key = col_key or ''
    row = dbq('SELECT board_id, column_id FROM board_columns WHERE col_key=? LIMIT 1', (key,))
    if not row:
        raise HTTPException(404, '板块不存在')
    # T-267i154：板块负责人必须与看板负责人同组 —— 先校验再认锁（失败不占锁）
    owner = _norm_acl_owner(req.owner)
    if owner:
        _grp_err = _column_owner_reject_error(row[0]['board_id'], owner)
        if _grp_err:
            raise HTTPException(400, _grp_err)
    # 编辑锁（2026-11-12 补缺）：板块配置纳入板块锁
    _lk = 'column:' + key
    _fresh = _lock_oneshot(_lk, username, '板块', '设置负责人')
    # 分级权限（2026-11-02）：指派板块负责人 = 看板负责人及以上
    perm_check(username, perm_chain(board_id=row[0]['board_id'], column_id=row[0]['column_id']),
               OP_ASSIGN_OWNER, LV_COLUMN_OWNER, 'column:' + key, min_level=LV_BOARD_OWNER)
    # T-267i332：板块负责人改派 = 部门长专属（管理员除外）
    if not _can_set_column_owner(username, row[0]['board_id']):
        raise HTTPException(403, '板块负责人只能由本部门长设定（管理员除外），如需调整请联系部门长')
    # 范围剔除（2026-11-17 用户要求）：板块负责人候选 = 上级看板负责人+参与人
    # （继承链），池外直接除名（响应带回 removed）
    _allowed = _column_allowed_accounts(row[0]['board_id'], username)
    _removed_owner = []
    if owner and _allowed is not None and owner not in _allowed:
        _removed_owner = [owner]
        owner = ''
    # T-267i163：设板块负责人自动从参与人除名（静默，无提示）
    _row = dbq('SELECT participants FROM board_columns WHERE col_key=?', (key,))
    _parts = ((_row[0]['participants'] if _row else '') or '')
    owner, _parts = _excl_owner_pair(owner, _parts, ',')
    dbe('UPDATE board_columns SET owner=?, participants=? WHERE col_key=?', (owner, _parts, key))
    audit_log(username, client_ip(request), 'column_acl', f'板块 {key}',
              f'设置板块负责人：{owner or "(无)"}'
              + (f'（剔除超范围 {len(_removed_owner)} 人）' if _removed_owner else ''), 'success')
    await ws_mgr.broadcast({'type': 'card_update', 'card_id': '*', 'by': username})
    if _fresh:
        _lock_release(_lk, username)
    return {'ok': True, 'col_key': key, 'owner': owner, 'participants': _parts,
            'removed': _account_names(_removed_owner)}


# ⚠️ 2026-11-04 下线两个批量接口（用户需求）：
#   ① POST /api/board-config/bulk   ——「应用到已选 N 个看板」（功能没用，已下线）
#   ② POST /api/board-config/bulk-delete ——「批量删除看板配置」（已改为删除看板本身，
#      新接口：POST /api/boards/bulk-delete）
# 删除看板本体请用 DELETE /api/boards/{board_id} 与 POST /api/boards/bulk-delete。

@app.put('/api/board-config/{cid}')
def update_board_config(cid: int, req: BoardConfigReq, username: str = Depends(require_auth), request: Request = None):
    """更新看板配置。board_id 创建后锁定，不可改挂其他看板。
    ⚠️ 不含归属年份 —— 年份在板块层单独配置。

    权限（2026-11-02）：**管理员，或该看板的负责人**（负责人 = 看板管理权）。
    """
    row = dbq('SELECT board_id FROM board_config WHERE id=?', (cid,))
    if not row:
        raise HTTPException(404, '配置不存在')
    _ensure_board_not_archived(row[0]['board_id'])   # #205ad-bis-2：封存看板锁定配置编辑
    # 分级权限（2026-11-02）：修改看板基本信息 = 看板负责人及以上
    perm_check(username, perm_chain(board_id=row[0]['board_id']),
               OP_UPDATE, LV_BOARD_OWNER, 'board:' + row[0]['board_id'])
    status = (req.status or '启用').strip(); remark = (req.remark or '').strip()
    _old_cfg = dbq('SELECT dept, dept_node_id FROM board_config WHERE id=?', (cid,))
    _old_nid = int((_old_cfg[0]['dept_node_id'] if _old_cfg else 0) or 0)
    _old_dept = ((_old_cfg[0]['dept'] if _old_cfg else '') or '').strip()
    dept_node_id, dept, _is_center = _resolve_dept_node(req.dept, req.dept_node_id)
    # T-267i144「无架构看板」：原归属节点已软删时，**原值必须可原样保留** ——
    # _dept_names() 只含未删节点，直接校验会把「保留原归属」判成 400（用户明确不得改写归属）。
    # 未变更判定：请求 dept_node_id 与库中一致，或按名称提交且名称一致。
    try:
        _req_nid = int(req.dept_node_id or 0)
    except (TypeError, ValueError):
        _req_nid = 0
    _dept_unchanged = bool(_old_nid) and (
        _req_nid == _old_nid
        or (not _req_nid and (req.dept or '').strip() == _old_dept))
    if _dept_unchanged:
        dept_node_id = _old_nid
        dept = _old_dept
        _nrow = dbq('SELECT node_type FROM org_nodes WHERE id=?', (_old_nid,))
        _is_center = 1 if (_nrow and _nrow[0]['node_type'] == 'center') else 0
    if not dept:
        raise HTTPException(400, '归属部门必填')
    _validate_board_config(dept, status, allow_missing_dept=_dept_unchanged)
    # #206 归属部门**变更**分级权限（2026-11-20 用户需求）：只能设置自己管理的部门；
    # 财务中心（中心级）仅 中心负责人/总经理/管理员/超管。未变更（保留原值）不收紧 ——
    # 有看板基本信息编辑权但无归属设置权的用户仍可改属性/备注。
    if int(dept_node_id or 0) != int(_old_nid or 0) and not _can_assign_board_dept(username, dept_node_id):
        raise HTTPException(403, '你无权将看板归属到「%s」（仅超级管理员/管理员/该部门负责人可设置；财务中心仅中心负责人/总经理/管理员）' % dept)
    # T-013d 协作部门：仅中心级归属可配（非中心一律清空）；None=保留原值（旧客户端兼容）
    collab_str = _clean_collab_depts(dept_node_id, req.collab_depts if _is_center else [])
    if collab_str is None:   # 未提交该字段 → 保留库中现值
        old = dbq('SELECT collab_depts FROM board_config WHERE id=?', (cid,))
        collab_str = (old[0]['collab_depts'] or '') if old else ''
    # ⚠️ 编辑锁必须放在**全部校验之后**获取（2026-11-20 T-207 实测踩坑）：
    #    此前锁先取、校验后做 → 校验失败的 403/400 路径不释放锁，
    #    看板被自己的失败请求锁死（后续任何人保存均 409「已被 xx 编辑中」）。
    _lk = 'board:' + row[0]['board_id']
    _fresh = _lock_oneshot(_lk, username, '看板', '保存配置')
    dbe('UPDATE board_config SET dept=?, dept_node_id=?, status=?, remark=?, collab_depts=? WHERE id=?',
        (dept, dept_node_id, status, remark, collab_str, cid))
    audit_log(username, client_ip(request), 'board_config_update', f'id={cid}',
              f'{dept} 状态={status}' + (f' 协作部门={collab_str or "无"}' if collab_str is not None else ''),
              'success')
    if _fresh:
        _lock_release(_lk, username)
    return {'ok': True}

@app.delete('/api/board-config/{cid}')
def delete_board_config(cid: int, username: str = Depends(require_auth), request: Request = None):
    """删除看板配置。权限：管理员，或该看板的负责人。"""
    r = dbq('SELECT board_id, dept FROM board_config WHERE id=?', (cid,))
    if not r:
        raise HTTPException(404, '配置不存在')
    # 分级权限（2026-11-02）：删除看板配置 = 看板负责人及以上
    # ⚠️ 校验全部前置，编辑锁最后取（同 update_board_config 的锁泄漏修复）
    perm_check(username, perm_chain(board_id=r[0]['board_id']),
               OP_DELETE, LV_BOARD_OWNER, 'board:' + r[0]['board_id'])
    # 编辑锁（2026-11-12 补缺）：与看板编辑弹窗同锁（board:<board_id>）
    _lk = 'board:' + r[0]['board_id']
    _fresh = _lock_oneshot(_lk, username, '看板', '删除配置')
    dbe('DELETE FROM board_config WHERE id=?', (cid,))
    row = r[0]
    audit_log(username, client_ip(request), 'board_config_delete',
              f'{row["dept"]}', f'id={cid}', 'success')
    if _fresh:
        _lock_release(_lk, username)
    return {'ok': True}

# ---------------- API：部门主页（文化展示区 / 标杆部门 / 模范个人 / 部门介绍） ----------------
# 图片一律以 data URL 存进数据库：同步脚本只传代码不传数据文件，
# 存文件系统会在同步后指向服务器上不存在的路径（图片直接失效）。
MAX_IMAGE_BYTES = 512 * 1024        # 单张图片上限 512KB（data URL 后的实际字节数）
MAX_PHOTO_BYTES = 2 * 1024 * 1024   # 个人照片上限 2MB（形象照比头像大得多）
ALLOWED_IMAGE_TYPES = ('image/jpeg', 'image/png', 'image/gif', 'image/webp')
ALLOWED_IMAGE_TYPES_SVG = ALLOWED_IMAGE_TYPES + ('image/svg+xml',)   # 仅小精灵上传开放（T-0181）


def _sanitize_svg(svg_text: str) -> str:
    """SVG 净化（T-0181）：SVG 可携带脚本，公开直出前必须剥离危险内容。
    标准库 ElementTree 白名单式清理：移除脚本类元素、事件属性、javascript: 与
    外链引用；拒绝 DOCTYPE/ENTITY（防 XML 实体炸弹）。非法 XML 直接 400。"""
    import xml.etree.ElementTree as ET
    head = svg_text[:600].lower()
    if '<!doctype' in head or '<!entity' in svg_text.lower():
        raise HTTPException(400, 'SVG 不允许包含 DOCTYPE / ENTITY 声明')
    try:
        root = ET.fromstring(svg_text)
    except Exception:
        raise HTTPException(400, 'SVG 内容不是合法的 XML')
    bad_tags = {'script', 'foreignobject', 'iframe', 'embed', 'object',
                'animate', 'set', 'handler', 'listener'}
    unsafe = False

    def clean(el):
        nonlocal unsafe
        tag = el.tag.rsplit('}', 1)[-1].lower()
        if tag in bad_tags:
            unsafe = True
            return True                      # 通知父级移除
        for k in list(el.attrib):
            kl = k.lower()
            v = (el.attrib[k] or '').strip().lower()
            if kl.startswith('on') or v.startswith('javascript:') or (
                    kl.endswith('href') and not (v.startswith('#') or v.startswith('data:'))):
                del el.attrib[k]             # 事件属性 / js: 引用 / 外链引用
        for child in list(el):
            if clean(child):
                el.remove(child)
        return False

    clean(root)
    if unsafe:
        raise HTTPException(400, 'SVG 含不允许的脚本或嵌入对象，请去除后重新上传')
    return ET.tostring(root, encoding='unicode')


def _check_image_data_url(data_url: str, max_bytes: int = None, allow_svg: bool = False) -> str:
    """校验图片 data URL：类型必须是常见图片格式，大小不得超过上限。
    返回完整 data URL（入库用）。不合规则抛 400。
    max_bytes：按用途区分上限（头像 512KB、个人照片 2MB）。
    allow_svg：仅小精灵上传开放 SVG（image/svg+xml，先净化再入库——SVG 可携带脚本，
    头像/照片等其它入口一律不开放）。"""
    limit = MAX_IMAGE_BYTES if max_bytes is None else max_bytes
    s = (data_url or '').strip()
    if not s:
        return ''
    if not s.startswith('data:'):
        raise HTTPException(400, '图片格式不正确')
    head, _, payload = s.partition(',')
    if not payload:
        raise HTTPException(400, '图片数据为空')
    mime = head[5:].split(';')[0].strip().lower()
    if mime not in (ALLOWED_IMAGE_TYPES_SVG if allow_svg else ALLOWED_IMAGE_TYPES):
        raise HTTPException(400, '仅支持 JPG / PNG / GIF / WebP' + (' / SVG' if allow_svg else '') + ' 格式的图片')
    # base64 长度 → 原始字节数（约 3/4）
    approx = len(payload) * 3 // 4
    if approx > limit:
        raise HTTPException(400, f'图片过大（{approx//1024}KB），请压缩到 {limit//1024}KB 以内')
    if mime == 'image/svg+xml':
        if ';base64' not in head.lower():
            raise HTTPException(400, 'SVG 必须以 base64 编码上传')
        import base64 as _b64
        try:
            svg_text = _b64.b64decode(payload).decode('utf-8')
        except Exception:
            raise HTTPException(400, 'SVG 数据无法解码')
        cleaned = _sanitize_svg(svg_text)
        return 'data:image/svg+xml;base64,' + _b64.b64encode(cleaned.encode('utf-8')).decode('ascii')
    return s

class ProfileReq(BaseModel):
    """个人资料：头像 + 个人照片 + 个人状态 + 基本信息（#152）"""
    avatar: str = ''          # 头像 data URL（空串=清除头像）
    photo: str = ''           # 个人照片 data URL（空串=清除照片）
    status_text: str = ''     # 个人状态（一句话）
    gender: str = ''          # 性别：'' / 男 / 女
    hire_date: str = ''       # 入司时间（YYYY-MM-DD）
    birth_date: str = ''      # 出生日期（YYYY-MM-DD）
    native_province: str = '' # 籍贯省
    native_city: str = ''     # 籍贯市
    phone: str = ''           # 手机号码（11 位手机号，可空）
    political_status: str = ''# 政治面貌
    departments: Optional[List[str]] = None   # #165 部门（多选）；None=本次不动该字段


_DATE_RE = re.compile(r'^\d{4}-\d{2}-\d{2}$')
_PHONE_RE = re.compile(r'^1[3-9]\d{9}$')


def _profile_date(v: str, label: str) -> str:
    """日期字段校验：空串放行；非空必须是 YYYY-MM-DD 且是真实日期。"""
    v = (v or '').strip()[:10]
    if not v:
        return ''
    if not _DATE_RE.match(v):
        raise HTTPException(400, '%s格式应为 YYYY-MM-DD' % label)
    try:
        _date.fromisoformat(v)
    except ValueError:
        raise HTTPException(400, '%s不是有效日期' % label)
    return v


@app.post('/api/profile')
def update_profile(req: ProfileReq, username: str = Depends(require_auth), request: Request = None):
    """保存个人资料（头像 + 个人照片 + 个人状态 + 基本信息）。仅能改自己的。"""
    avatar = _check_image_data_url(req.avatar) if (req.avatar or '').strip() else ''
    # 个人照片用独立上限（2MB）；照片与头像分开校验，互不影响
    photo = _check_image_data_url(req.photo, MAX_PHOTO_BYTES) if (req.photo or '').strip() else ''
    status_text = (req.status_text or '').strip()   # T-267i102：上限已在上面按配置校验
    # #152 基本信息字段：逐个清洗 + 轻校验
    gender = req.gender if req.gender in ('', '男', '女') else ''
    hire_date = _profile_date(req.hire_date, '入司时间')
    birth_date = _profile_date(req.birth_date, '出生日期')
    # T-267i102：原为硬编码截断 → 按【字数限制】配置校验（手机号仍是固定 11 位格式校验）
    text_check_field('pf_native_province', req.native_province)
    text_check_field('pf_native_city', req.native_city)
    text_check_field('pf_political', req.political_status)
    text_check_field('pf_status', req.status_text)
    native_province = (req.native_province or '').strip()
    native_city = (req.native_city or '').strip()
    phone = (req.phone or '').strip()[:11]
    if phone and not _PHONE_RE.match(phone):
        raise HTTPException(400, '手机号码格式不正确（应为 11 位手机号）')
    political_status = (req.political_status or '').strip()
    # #165 部门：写 team_members.departments（成员维度单一来源）+ 强映射架构参与人。
    #   未绑定成员的账号无处落（列在 team_members 上）→ 明确报错而非假装成功。
    member_depts_out = None
    if req.departments is not None:
        mrow2 = dbq('SELECT id FROM team_members WHERE account=? LIMIT 1', (username,))
        if not mrow2:
            raise HTTPException(400, '当前账号未绑定成员，无法保存部门')
        member_depts_out = _clean_dept_list(req.departments)
        _set_member_departments(mrow2[0]['id'], member_depts_out)
    # T-191 人员媒体历史：头像/照片变更留档（本人上传同样记录 → 管理端可按条回滚）
    _um = dbq('SELECT avatar, photo FROM users WHERE username=?', (username,))
    if _um:
        if (_um[0]['avatar'] or '') != avatar:
            _log_user_media(username, 'avatar', _um[0]['avatar'] or '', avatar, username)
        if (_um[0]['photo'] or '') != photo:
            _log_user_media(username, 'photo', _um[0]['photo'] or '', photo, username)
    # T-013b 登录页通知栏：超级管理员个人中心的「登入通知」字段（同一输入框）
    #   写全局配置 app_settings.login_notice；**users.status_text 保持原值不动**
    #   （顶栏个人状态栏语义不变）。非超管用户完全走原「个人状态」逻辑。
    if username == SUPER_ADMIN:
        # T-013f：登入通知变更 → 状态快照（旧值→新值）
        _notice_old = _get_setting('login_notice', '')
        _set_setting('login_notice', status_text)
        _record_state('login_notice', 'global', 'login_notice', _notice_old, status_text, username)
        dbe('UPDATE users SET avatar=?, photo=?, gender=?, hire_date=?,'
            ' birth_date=?, native_province=?, native_city=?, phone=?, political_status=?'
            ' WHERE username=?',
            (avatar, photo, gender, hire_date, birth_date,
             native_province, native_city, phone, political_status, username))
    else:
        # T-013f：个人状态变更 → 状态快照
        _st_old = dbq('SELECT status_text FROM users WHERE username=?', (username,))
        _st_old = (_st_old[0]['status_text'] or '') if _st_old else ''
        dbe('UPDATE users SET avatar=?, photo=?, status_text=?, gender=?, hire_date=?,'
            ' birth_date=?, native_province=?, native_city=?, phone=?, political_status=?'
            ' WHERE username=?',
            (avatar, photo, status_text, gender, hire_date, birth_date,
             native_province, native_city, phone, political_status, username))
        _record_state('profile_status', username, 'status_text', _st_old, status_text, username)
    parts = []
    if avatar:
        parts.append('更新头像')
    if photo:
        parts.append('更新个人照片')
    if username == SUPER_ADMIN:
        if status_text:
            parts.append('更新登入通知')
    elif status_text:
        parts.append('更新个人状态')
    if any((gender, hire_date, birth_date, native_province, native_city, phone, political_status)):
        parts.append('更新基本信息')
    audit_log(username, client_ip(request), 'profile_update', '个人资料',
              '，'.join(parts) or '更新个人资料', 'success')
    # 回显部门：本次提交了就用提交值；否则回读当前值（未绑定成员 = 空名单）
    if member_depts_out is None:
        _drow = dbq('SELECT departments FROM team_members WHERE account=? LIMIT 1', (username,))
        member_depts_out = ([x.strip() for x in ((_drow[0]['departments'] if _drow else '') or '').split(',')
                             if x.strip()] if _drow else [])
    return {'ok': True, 'avatar': avatar, 'photo': photo, 'status_text': status_text,
            'gender': gender, 'hire_date': hire_date, 'birth_date': birth_date,
            'native_province': native_province, 'native_city': native_city,
            'phone': phone, 'political_status': political_status,
            'departments': member_depts_out}


class PasswordChangeReq(BaseModel):
    old_password: str
    new_password: str


@app.post('/api/profile/password')
def change_password(req: PasswordChangeReq, username: str = Depends(require_auth), request: Request = None):
    """修改自己的密码：必须校验旧密码；成功后当前令牌失效（需重新登录）。"""
    old = req.old_password or ''
    new = req.new_password or ''
    if not old:
        raise HTTPException(400, '请输入原密码')
    if len(new) < 6:
        raise HTTPException(400, '新密码至少 6 位')
    u = dbq('SELECT password_hash FROM users WHERE username=?', (username,))
    if not u:
        raise HTTPException(404, '账号不存在')
    if not verify_pw(old, u[0]['password_hash']):
        audit_log(username, client_ip(request), 'password_change', '修改密码', '原密码错误', 'failed')
        raise HTTPException(400, '原密码不正确')
    if old == new:
        raise HTTPException(400, '新密码不能与原密码相同')
    dbe('UPDATE users SET password_hash=? WHERE username=?', (hash_pw(new), username))
    audit_log(username, client_ip(request), 'password_change', '修改密码', '密码修改成功', 'success')
    return {'ok': True, 'need_relogin': True}


# ---------------- API：人员管理（T-191；T-191d 权限改为「部门负责人及以上」） ----------------
# ① 人员信息全字段清单（users + team_members 合并）；
# ② 头像/照片统一管理（参照小精灵图模块：网格展示、替换/清除、历史按条回滚、
#    全量快照与回滚）。图片本体始终以 data URL 存 users.avatar / users.photo，
#    历史与快照表只做留档 —— 「数据持久化到数据库」天然满足，bat 快照链可直接备份 app.db。
#
# 权限口径（T-191d，用户确认）：
#   · 开放对象 = **部门负责人及以上**（总经理 / 中心负责人 / 部门负责人 / 管理员 / 超管）；
#     小组组长及以下不开放；
#   · 总经理 / 中心负责人 / 管理员 / 超管 → 查看与管理**全部**人员；
#   · 部门负责人 → 仅**本部门**（负责部门 + 其全部后代节点）的人员；
#   · 岗位判定与 perm.py _arch_leader_nodes 同构（双来源并集）：
#       来源 A = org_nodes.owner 显式配置（仅 center/dept 节点 —— 小组的 owner 不算）；
#       来源 B = org_appointments 岗位任命 role_key ∈ (gm, center_head, dept_head)。
STAFF_MEDIA_FIELDS = ('avatar', 'photo')
STAFF_MEDIA_LABEL = {'avatar': '头像', 'photo': '个人照片'}
STAFF_LEADER_ROLES = ('gm', 'center_head', 'dept_head')


def _staff_perm(username: str):
    """人员管理权限判定（T-191d）。

    返回 (allowed, all_scope, scope_ids)
      allowed=False          → 部门负责人以下 → 403；
      all_scope=True         → 管理员 / 总经理 / 中心负责人 → 全部人员；
      scope_ids=set(node_id) → 部门负责人 → 负责部门 + 全部后代节点的 id 集合。
    """
    if is_admin(username):
        return True, True, None
    names = identity_names(username, dbq)
    marks = ','.join('?' * len(names))
    all_scope = False
    dept_nodes = set()
    # 来源 A：显式节点负责人（仅 center/dept —— 小组节点 owner 不是「部门负责人」）
    for r in dbq('SELECT id, node_type FROM org_nodes WHERE owner IN (%s)' % marks, tuple(names)):
        if r['node_type'] == 'center':
            all_scope = True
        elif r['node_type'] == 'dept':
            dept_nodes.add(r['id'])
    # 来源 B：岗位任命
    rows = dbq(
        'SELECT DISTINCT a.node_id, a.role_key, n.node_type FROM org_appointments a'
        ' JOIN team_members m ON m.id=a.member_id'
        ' JOIN org_nodes n ON n.id=a.node_id'
        ' WHERE a.role_key IN (%s) AND (m.account IN (%s) OR m.name IN (%s))'
        % (','.join('?' * len(STAFF_LEADER_ROLES)), marks, marks),
        tuple(STAFF_LEADER_ROLES) + tuple(names) + tuple(names))
    for r in rows:
        if r['role_key'] in ('gm', 'center_head') or r['node_type'] == 'center':
            all_scope = True
        elif r['role_key'] == 'dept_head':
            dept_nodes.add(r['node_id'])
    if all_scope:
        return True, True, None
    if not dept_nodes:
        return False, False, None
    # 部门负责人：负责部门 + 全部后代节点（子部门 / 子组）—— 沿 _arch_scope_nodes 同款展开
    nmap = _org_node_map()
    scope_ids = set()
    for nid in dept_nodes:
        scope_ids.add(nid)
        stack = [nid]
        while stack:
            cur = stack.pop()
            for cid, n in nmap.items():
                if n.get('parent_id') == cur:
                    scope_ids.add(cid)
                    stack.append(cid)
    return True, False, scope_ids


def _staff_scope_check(username: str, all_scope: bool, scope_ids, target: str) -> bool:
    """target 账号是否在人员管理范围内（all_scope 恒过；部门负责人按节点范围判定）。

    成员命中范围的两条路径（任一即可）：
      ① team_members.departments 里的部门名 ∈ 范围节点名集合；
      ② 该成员在范围节点上有 org_appointments 任命（挂靠为空但被任命的场景）。
    未绑定成员的账号（如内置 admin）仅 all_scope 用户可见。
    """
    if all_scope:
        return True
    node_ids = scope_ids or set()
    if not node_ids:
        return False
    nmap = _org_node_map()
    names = {nmap[i]['name'] for i in node_ids if i in nmap}
    m = dbq('SELECT id, departments FROM team_members WHERE account=? LIMIT 1', (target,))
    if not m:
        return False          # 未绑定成员的账号 → 部门负责人不可见
    depts = [x.strip() for x in (m[0]['departments'] or '').split(',') if x.strip()]
    if any(d in names for d in depts):
        return True
    return bool(dbq('SELECT 1 FROM org_appointments WHERE member_id=? AND node_id IN (%s) LIMIT 1'
                    % ','.join('?' * len(node_ids)), (m[0]['id'], *node_ids)))


def require_staff(username: str = Depends(require_auth)):
    """人员管理准入依赖（T-191d）：部门负责人及以上，返回 (username, all_scope, scope_ids)。"""
    allowed, all_scope, scope_ids = _staff_perm(username)
    if not allowed:
        raise HTTPException(403, '人员管理仅对部门负责人及以上开放')
    return (username, all_scope, scope_ids)


def _log_user_media(username: str, field: str, old: str, new: str, by: str):
    """头像/照片变更留档（T-191）：新旧值各存完整 data URL，供按条回滚。"""
    dbe('INSERT INTO user_media_history (username, field, old_value, new_value, changed_by)'
        ' VALUES (?,?,?,?,?)', (username, field, old or '', new or '', by))


def _serve_user_media(username: str, field: str) -> Response:
    """users.avatar / users.photo 的 data URL 解码直出（管理端查看，不过公开面）。"""
    if field not in STAFF_MEDIA_FIELDS:
        raise HTTPException(404, '未知图片字段')
    row = dbq('SELECT %s FROM users WHERE username=?' % field, (username,))
    if not row or not (row[0][field] or '').strip():
        raise HTTPException(404, '该用户未上传' + STAFF_MEDIA_LABEL[field])
    try:
        head, _, payload = row[0][field].partition(',')
        mime = head[5:].split(';')[0].strip().lower() or 'image/png'
        raw = base64.b64decode(payload)
    except Exception:
        raise HTTPException(500, '图片数据损坏')
    # no-store：同一 URL 的内容会被替换/清除，绝不能缓存
    return Response(content=raw, media_type=mime,
                    headers={'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff'})


@app.get('/api/staff/list')
def staff_list(actor_info=Depends(require_staff), request: Request = None):
    """人员信息全字段清单（T-191；T-191d 权限：部门负责人及以上）。

    team_members 为主行、users 左联（按 account 绑定），未绑定成员的账号
    （如内置 admin）单独补行 —— **仅 all_scope 用户可见**（部门负责人看不到
    无部门归属的账号）。头像/照片只给存在标志，图片内容走
    /api/staff/img/{username}/{field} 按需直出（避免清单载荷爆炸）。
    返回 scope: 'all' | 'dept' 供前端提示可见范围。
    """
    actor, all_scope, scope_ids = actor_info
    users = {r['username']: r for r in dbq(
        'SELECT username, role, status_text, last_login_at, last_login_ip, created_at,'
        " (avatar<>'') AS has_avatar, (photo<>'') AS has_photo,"
        ' gender, hire_date, birth_date, native_province, native_city, phone, political_status'
        ' FROM users')}

    def _row(name, mid, acc, emp_no, departments, departed):
        u = users.get(acc) if acc else None
        return {
            'member_id': mid, 'name': name, 'username': (acc or ''),
            'role': (u['role'] if u else '') or '',
            'emp_no': emp_no or '', 'departments': departments or '',
            'departed': bool(departed),
            'gender': ((u['gender'] if u else '') or ''),
            'hire_date': ((u['hire_date'] if u else '') or ''),
            'birth_date': ((u['birth_date'] if u else '') or ''),
            'native_province': ((u['native_province'] if u else '') or ''),
            'native_city': ((u['native_city'] if u else '') or ''),
            'phone': ((u['phone'] if u else '') or ''),
            'political_status': ((u['political_status'] if u else '') or ''),
            'status_text': ((u['status_text'] if u else '') or ''),
            'has_avatar': bool(u and u['has_avatar']),
            'has_photo': bool(u and u['has_photo']),
            'last_login_at': ((u['last_login_at'] if u else '') or ''),
            'last_login_ip': ((u['last_login_ip'] if u else '') or ''),
            'created_at': ((u['created_at'] if u else '') or ''),
        }

    out = []
    linked = set()
    for m in dbq('SELECT id, name, account, emp_no, departments, status FROM team_members ORDER BY id'):
        acc = m['account'] or ''
        if acc:
            linked.add(acc)
        out.append((m['name'], m['id'], acc, m['emp_no'], m['departments'],
                    m['status'] == 'departed'))
    unbound = []
    for acc, u in users.items():
        if acc not in linked:
            unbound.append((acc, None, acc, '', '', False))
    # T-191d 部门负责人范围过滤：成员行按「部门名 ∈ 范围节点名」或「任命 ∈ 范围节点」
    rows = out + unbound
    # T-194 建库期遗留测试账号仅超级管理员可见（超管本人仍可查看以便后续清理）
    if actor != SUPER_ADMIN:
        rows = [r for r in rows if r[2] not in LEGACY_TEST_ACCOUNTS]
    if not all_scope:
        nmap = _org_node_map()
        scope_names = {nmap[i]['name'] for i in (scope_ids or set()) if i in nmap}
        scope_appt_ids = set()
        if out:
            mids = [r[1] for r in out]
            marks = ','.join('?' * len(mids))
            amap = defaultdict(set)
            for r in dbq('SELECT member_id, node_id FROM org_appointments WHERE member_id IN (%s)' % marks,
                         tuple(mids)):
                amap[r['member_id']].add(r['node_id'])
            keep = set()
            for r in out:
                depts = [x.strip() for x in (r[4] or '').split(',') if x.strip()]
                if any(d in scope_names for d in depts) or (amap.get(r[1]) or set()) & (scope_ids or set()):
                    keep.add(r[1])
            rows = [r for r in out if r[1] in keep]
        else:
            rows = []
        # 未绑定成员的账号对部门负责人不可见（包括部门负责人自己若未绑定成员）
    audit_log(actor, client_ip(request), 'view', '人员管理',
              '查看人员信息清单（%s）' % ('全部' if all_scope else '本部门'),
              'success')
    return {'staff': [_row(*r) for r in rows], 'scope': 'all' if all_scope else 'dept'}


def _staff_img_auth(tk: Optional[str] = Cookie(None, alias='tk'),
                    authorization: Optional[str] = Header(None)):
    """人员图片直出的**窄域鉴权**（T-191b 修复「预览大图加载失败」）：

    <img src> 请求**不会携带 Authorization 头**（浏览器图片请求不带自定义头），
    只认 Bearer 的全局 require_auth 会让缩略图/大图全部 401。
    前端登录时已写 tk cookie（login.html / setTkCookie），这里对**本端点单独**
    接受「Bearer 头 或 tk cookie」双通道 —— 不动全局 require_auth（其余 API
    仍严格走 Bearer 头，避免 cookie 通道扩大攻击面）。
    """
    token = None
    if authorization and authorization.startswith('Bearer '):
        token = authorization[7:]
    elif tk:
        token = tk
    username = verify_token(token) if token else None
    if not username:
        raise HTTPException(401, '未登录')
    if not is_admin(username):
        raise HTTPException(403, '需要管理员权限')
    return username


@app.get('/api/staff/img/{acc}/{field}')
def staff_img(acc: str, field: str, actor_info=Depends(require_staff)):
    """人员头像/照片直出（部门负责人及以上，**范围校验**：仅可查看本部门人员；
    no-store 防替换后读到旧图）。"""
    actor, all_scope, scope_ids = actor_info
    if not _staff_scope_check(actor, all_scope, scope_ids, acc):
        raise HTTPException(403, '仅可查看本部门人员的图片')
    return _serve_user_media(acc, field)


class StaffMediaReq(BaseModel):
    username: str           # 目标账号
    field: str              # avatar / photo
    data: str = ''          # 图片 data URL；空串 = 清除


@app.post('/api/staff/media')
def staff_media_set(req: StaffMediaReq, actor_info=Depends(require_staff),
                    request: Request = None):
    """管理员代管头像/照片：设置（data URL）或清除（data 空串）。每次变更留档。
    ⚠️ T-191d：部门负责人仅可管理**本部门**人员的头像/照片。"""
    actor, all_scope, scope_ids = actor_info
    if req.field not in STAFF_MEDIA_FIELDS:
        raise HTTPException(400, 'field 仅支持 avatar / photo')
    acc = (req.username or '').strip()
    if not acc:
        raise HTTPException(400, '缺少目标账号')
    if not _staff_scope_check(actor, all_scope, scope_ids, acc):
        raise HTTPException(403, '仅可管理本部门人员的头像/照片')
    if (req.data or '').strip():
        limit = MAX_IMAGE_BYTES if req.field == 'avatar' else MAX_PHOTO_BYTES
        data = _check_image_data_url(req.data, limit)
    else:
        data = ''
    row = dbq('SELECT username, %s FROM users WHERE username=?' % req.field, (acc,))
    if not row:
        raise HTTPException(404, '账号不存在')
    old = row[0][req.field] or ''
    if old == data:
        return {'ok': True, 'changed': False}
    dbe('UPDATE users SET %s=? WHERE username=?' % req.field, (data, acc))
    _log_user_media(acc, req.field, old, data, actor)
    audit_log(actor, client_ip(request), 'staff_media', '人员管理',
              '%s %s 的%s' % ('清除' if not data else '设置', acc, STAFF_MEDIA_LABEL[req.field]),
              'success')
    return {'ok': True, 'changed': True}


@app.get('/api/staff/media/history')
def staff_media_history(user: Optional[str] = None, field: Optional[str] = None,
                        limit: int = 100, actor_info=Depends(require_staff)):
    """头像/照片变更历史（T-191）：不含 data URL 本体，只给存在标志与大小，
    按条回滚时旧值从库内直取（前端拿不到也不需要拿到大图数据）。
    ⚠️ T-191d：部门负责人仅见**本部门**人员的变更记录（范围外条目直接过滤）。"""
    actor, all_scope, scope_ids = actor_info
    if field and field not in STAFF_MEDIA_FIELDS:
        raise HTTPException(400, 'field 仅支持 avatar / photo')
    rows = dbq('SELECT id, username, field, old_value, new_value, changed_by, changed_at'
               ' FROM user_media_history ORDER BY id DESC LIMIT ?', (max(1, min(limit, 300)),))
    out = []
    for r in rows:
        if user and r['username'] != user:
            continue
        if field and r['field'] != field:
            continue
        if not _staff_scope_check(actor, all_scope, scope_ids, r['username']):
            continue
        out.append({
            'id': r['id'], 'username': r['username'], 'field': r['field'],
            'changed_by': r['changed_by'], 'changed_at': r['changed_at'],
            'has_old': bool(r['old_value']), 'has_new': bool(r['new_value']),
            'old_kb': len(r['old_value']) * 3 // 4 // 1024,
            'new_kb': len(r['new_value']) * 3 // 4 // 1024,
        })
    return {'history': out}


@app.post('/api/staff/media/history/{hid}/restore')
def staff_media_history_restore(hid: int, actor_info=Depends(require_staff),
                                request: Request = None):
    """按条回滚：把该条历史的「旧值」写回当前字段（回滚本身同样留档，可再回滚找回）。
    ⚠️ T-191d：部门负责人仅可回滚**本部门**人员的历史条目。"""
    actor, all_scope, scope_ids = actor_info
    h = dbq('SELECT username, field, old_value FROM user_media_history WHERE id=?', (hid,))
    if not h:
        raise HTTPException(404, '历史记录不存在')
    acc, field, old = h[0]['username'], h[0]['field'], h[0]['old_value'] or ''
    if not _staff_scope_check(actor, all_scope, scope_ids, acc):
        raise HTTPException(403, '仅可回滚本部门人员的变更')
    cur = dbq('SELECT %s FROM users WHERE username=?' % field, (acc,))
    if not cur:
        raise HTTPException(404, '账号已不存在，无法回滚')
    now = cur[0][field] or ''
    if now == old:
        return {'ok': True, 'changed': False}
    dbe('UPDATE users SET %s=? WHERE username=?' % field, (old, acc))
    _log_user_media(acc, field, now, old, actor)
    audit_log(actor, client_ip(request), 'staff_media', '人员管理',
              '回滚 %s 的%s（历史 #%d）' % (acc, STAFF_MEDIA_LABEL[field], hid), 'success')
    return {'ok': True, 'changed': True}


def _require_staff_all_scope(actor_info):
    """快照级整包备份/回滚的准入：仅 all_scope 用户（总经理/中心负责人/管理员）——
    快照是全局操作（覆盖全部账号），部门负责人无权触发。"""
    actor, all_scope, scope_ids = actor_info
    if not all_scope:
        raise HTTPException(403, '快照级整包备份/回滚仅总经理/中心负责人/管理员可用')
    return actor


@app.get('/api/staff/media/snapshots')
def staff_media_snapshots(actor_info=Depends(require_staff)):
    """快照清单（不含 data 本体；users = 快照覆盖的账号数）。"""
    _require_staff_all_scope(actor_info)
    rows = dbq('SELECT id, data, note, created_by, created_at FROM user_media_snapshots'
               ' ORDER BY id DESC LIMIT 50')
    out = [{'id': r['id'], 'note': r['note'], 'created_by': r['created_by'],
            'created_at': r['created_at'],
            'users': len(json.loads(r['data'] or '{}'))} for r in rows]
    return {'snapshots': out}


class StaffMediaSnapReq(BaseModel):
    note: str = ''


@app.post('/api/staff/media/snapshots')
def staff_media_snapshot_create(req: StaffMediaSnapReq, actor_info=Depends(require_staff),
                                request: Request = None):
    """创建全量快照：所有账号的头像+照片整包备份（含空值 → 回滚 = 忠实还原）。"""
    username = _require_staff_all_scope(actor_info)
    data = {}
    for r in dbq('SELECT username, avatar, photo FROM users'):
        data[r['username']] = {'avatar': r['avatar'] or '', 'photo': r['photo'] or ''}
    dbe('INSERT INTO user_media_snapshots (data, note, created_by) VALUES (?,?,?)',
        (json.dumps(data, ensure_ascii=False), (req.note or '').strip()[:100], username))
    sid = dbq('SELECT id FROM user_media_snapshots ORDER BY id DESC LIMIT 1')[0]['id']
    audit_log(username, client_ip(request), 'staff_media_snapshot', '人员管理',
              '创建头像/照片快照 #%d（%d 个账号）' % (sid, len(data)), 'success')
    return {'ok': True, 'id': sid, 'users': len(data)}


@app.post('/api/staff/media/snapshots/{sid}/restore')
def staff_media_snapshot_restore(sid: int, actor_info=Depends(require_staff),
                                 request: Request = None):
    """回滚快照：整包还原所有账号的头像+照片（与快照时点逐字段比对，仅写有变化的；
    每个被还原的字段同样留档 → 误回滚可再找回。回滚不自动产生新快照 ——
    与 T-0190 偏好备份同口径：备份的唯一入口是显式手动创建）。"""
    username = _require_staff_all_scope(actor_info)
    row = dbq('SELECT data FROM user_media_snapshots WHERE id=?', (sid,))
    if not row:
        raise HTTPException(404, '快照不存在')
    try:
        data = json.loads(row[0]['data'] or '{}')
    except Exception:
        raise HTTPException(500, '快照数据损坏')
    changed = 0
    for acc, fields in data.items():
        cur = dbq('SELECT avatar, photo FROM users WHERE username=?', (acc,))
        if not cur:
            continue
        for f in STAFF_MEDIA_FIELDS:
            want = (fields.get(f) or '') if isinstance(fields, dict) else ''
            if (cur[0][f] or '') != want:
                dbe('UPDATE users SET %s=? WHERE username=?' % f, (want, acc))
                _log_user_media(acc, f, cur[0][f] or '', want, username)
                changed += 1
    audit_log(username, client_ip(request), 'staff_media_snapshot', '人员管理',
              '回滚头像/照片快照 #%d（还原 %d 个字段）' % (sid, changed), 'success')
    return {'ok': True, 'changed': changed}


class DeptProfileReq(BaseModel):
    slogan: str = ''       # 文化标语
    intro: str = ''        # 部门职能介绍
    photo: str = ''        # 团队合照（data URL）

class DeptHonorReq(BaseModel):
    kind: str = 'dept'                       # 'dept'=标杆部门 / 'person'=模范个人
    target_name: str = ''                    # 标杆部门名 / 模范个人姓名
    photo: str = ''                          # 照片（data URL）
    remark: str = ''                         # 备注
    sort: int = 0

@app.get('/api/dept/{dept}/page')
def get_dept_page(dept: str, username: str = Depends(require_auth)):
    """部门主页数据：文化资料 + 标杆/模范 + 事项统计 + 成员/工作组。
    统计口径与「事项统计」模块一致：按当前用户可见范围过滤。"""
    if dept not in _dept_names():
        raise HTTPException(404, '部门不存在')
    boards, columns = user_allowed(username)
    prof = dbq('SELECT dept, slogan, intro, photo, updated_at FROM dept_profile WHERE dept=?', (dept,))
    honors = dbq('''SELECT id, dept, kind, target_name, photo, remark, sort, created_at
                    FROM dept_honors WHERE dept=? ORDER BY kind, sort, id''', (dept,))
    # 该部门下的看板（看板管理里配置的归属部门）
    dept_boards = [b['board_id'] for b in dbq('SELECT board_id FROM board_config WHERE dept=?', (dept,))]
    # 普通用户只看到自己可见的看板（与 /api/me 口径一致）
    if boards is not None:
        dept_boards = [b for b in dept_boards if b in boards]
    # 事项统计：只看该部门的看板，且是主事项（parent_id=''）
    # T-267i301-bis：补 notstarted —— 缺这个 key 时遇到「未开始」事项直接 KeyError（部门页 500）
    stat = {'total': 0, 'done': 0, 'progressing': 0, 'notstarted': 0,
            'open': 0, 'overdue': 0, 'owner_missing': 0}
    owner_cnt = defaultdict(int)
    if dept_boards:
        marks = ','.join('?' * len(dept_boards))
        rows = dbq(f"""SELECT c.* FROM cards c
                       WHERE c.deleted=0 AND c.parent_id='' AND c.board_id IN ({marks})""",
                    tuple(dept_boards))
        today = time.strftime('%Y-%m-%d')
        for r in rows:
            if not perm_pass(dict(r), boards, columns):
                continue
            stat['total'] += 1
            st = r['status'] or 'open'
            if st == 'done':
                stat['done'] += 1
            elif st == 'progressing':
                stat['progressing'] += 1
            elif st == 'notstarted':
                stat['notstarted'] += 1
            else:
                stat['open'] += 1
            if r['due'] and st != 'done' and r['due'] < today:
                stat['overdue'] += 1
            names = _people_split(_p_names(r['owner'] or ''))   # T-267i430：账号 → 姓名
            if not names:
                stat['owner_missing'] += 1
            for n in names:
                owner_cnt[n] += 1
    # 部门成员与工作组（来自 workgroups / team_members，用于介绍页的组织架构）
    wgs = dbq('SELECT id, name, parent_id, leader, function FROM workgroups ORDER BY id')
    members = dbq('SELECT id, name, account, workgroups FROM team_members ORDER BY id')
    member_names = {m['name'] for m in members}
    # 顶层部门 → 其下的工作组（按 workgroups 的 parent_id 关系）
    top = [w for w in wgs if not w['name'] or w['name'] == dept]
    tree = []
    for t in wgs:
        if t['name'] == dept or (t['parent_id'] and any(p['id'] == t['parent_id'] and p['name'] == dept for p in wgs)):
            tree.append({
                'id': t['id'], 'name': t['name'], 'leader': t['leader'],
                'function': t['function'],
                'members': sorted([m['name'] for m in members if t['name'] and t['name'] in (m['workgroups'] or '')]),
            })
    return {
        'dept': dept,
        'profile': dict(prof[0]) if prof else {'dept': dept, 'slogan': '', 'intro': '', 'photo': '', 'updated_at': ''},
        'honors': [dict(h) for h in honors],
        'stats': stat,
        'owner_stats': [{'owner': k, 'count': v} for k, v in
                        sorted(owner_cnt.items(), key=lambda kv: (-kv[1], kv[0]))],
        'workgroups': tree,
        'boards': dept_boards,
    }

@app.put('/api/dept/{dept}/profile')
def update_dept_profile(dept: str, req: DeptProfileReq, username: str = Depends(require_admin), request: Request = None):
    """保存部门文化资料（仅管理员可编辑）"""
    if dept not in _dept_names():
        raise HTTPException(404, '部门不存在')
    # 编辑锁（2026-11-12 补缺）：部门文化资料按部门加锁（新认领写完即释放）
    _lk = 'dept:' + dept
    _fresh = _lock_oneshot(_lk, username, '部门主页', '保存文化资料')
    photo = _check_image_data_url(req.photo)
    # T-267i102：原为硬编码截断 → 改为按【字数限制】配置校验（超限明确报错，不静默丢内容）
    text_check_field('dept_slogan', req.slogan)
    text_check_field('dept_intro', req.intro)
    slogan = (req.slogan or '').strip()
    intro = (req.intro or '').strip()
    dbe('''INSERT INTO dept_profile (dept, slogan, intro, photo, updated_at)
           VALUES (?,?,?,?,datetime('now','localtime'))
           ON CONFLICT(dept) DO UPDATE SET
             slogan=excluded.slogan, intro=excluded.intro,
             photo=excluded.photo, updated_at=excluded.updated_at''',
        (dept, slogan, intro, photo))
    audit_log(username, client_ip(request), 'dept_profile_update', dept,
              f'更新部门文化资料（标语 {len(slogan)} 字）', 'success')
    if _fresh:
        _lock_release(_lk, username)
    return {'ok': True}

@app.post('/api/dept/{dept}/honors')
def create_dept_honor(dept: str, req: DeptHonorReq, username: str = Depends(require_admin), request: Request = None):
    """新增标杆部门 / 模范个人（仅管理员）"""
    if dept not in _dept_names():
        raise HTTPException(404, '部门不存在')
    if req.kind not in ('dept', 'person'):
        raise HTTPException(400, '类型必须是标杆部门(dept)或模范个人(person)')
    # T-267i102：硬编码截断 → 按配置校验
    text_check_field('dept_honor_name', req.target_name)
    text_check_field('dept_honor_remark', req.remark)
    name = (req.target_name or '').strip()
    if not name:
        raise HTTPException(400, '名称不能为空')
    photo = _check_image_data_url(req.photo)
    dbe('''INSERT INTO dept_honors (dept, kind, target_name, photo, remark, sort)
           VALUES (?,?,?,?,?,?)''',
        (dept, req.kind, name, photo, (req.remark or '').strip(), req.sort))
    audit_log(username, client_ip(request), 'dept_honor_create', dept,
              f'新增{"标杆部门" if req.kind=="dept" else "模范个人"} {name}', 'success')
    return {'ok': True}

@app.put('/api/dept/honors/{hid}')
def update_dept_honor(hid: int, req: DeptHonorReq, username: str = Depends(require_admin), request: Request = None):
    if req.kind not in ('dept', 'person'):
        raise HTTPException(400, '类型必须是标杆部门(dept)或模范个人(person)')
    cur = dbq('SELECT id, dept, target_name FROM dept_honors WHERE id=?', (hid,))
    if not cur:
        raise HTTPException(404, '记录不存在')
    # 编辑锁（2026-11-12）：部门主页内容按部门加锁，key = dept:<dept>（新认领写完即释放）
    _lk = 'dept:' + cur[0]['dept']
    _fresh = _lock_oneshot(_lk, username, '部门主页', '编辑荣誉')
    photo = _check_image_data_url(req.photo)
    dbe('''UPDATE dept_honors SET kind=?, target_name=?, photo=?, remark=?, sort=? WHERE id=?''',
        (req.kind, (req.target_name or '').strip()[:60], photo,
         (req.remark or '').strip(), req.sort, hid))
    audit_log(username, client_ip(request), 'dept_honor_update', cur[0]['dept'],
              f'更新 id={hid}', 'success')
    if _fresh:
        _lock_release(_lk, username)
    return {'ok': True}

@app.delete('/api/dept/honors/{hid}')
def delete_dept_honor(hid: int, username: str = Depends(require_admin), request: Request = None):
    cur = dbq('SELECT id, dept FROM dept_honors WHERE id=?', (hid,))
    if not cur:
        raise HTTPException(404, '记录不存在')
    # 编辑锁（2026-11-12 补缺）：按部门加锁（新认领写完即释放）
    _lk = 'dept:' + cur[0]['dept']
    _fresh = _lock_oneshot(_lk, username, '部门主页', '删除荣誉')
    dbe('DELETE FROM dept_honors WHERE id=?', (hid,))
    audit_log(username, client_ip(request), 'dept_honor_delete', cur[0]['dept'],
              f'删除 id={hid}', 'success')
    if _fresh:
        _lock_release(_lk, username)
    return {'ok': True}

@app.get('/api/dept/{dept}/posts')
def get_dept_posts(dept: str, username: str = Depends(require_auth)):
    """部门介绍页的发文列表（部门文化内容区）"""
    if dept not in _dept_names():
        raise HTTPException(404, '部门不存在')
    rows = dbq('''SELECT id, dept, title, content, images, author, created_at
                   FROM dept_posts WHERE dept=? ORDER BY id DESC LIMIT 100''', (dept,))
    return {'posts': [dict(r) for r in rows]}

class DeptPostReq(BaseModel):
    title: str = ''
    content: str = ''
    images: list[str] = []      # 图片 data URL 列表

@app.post('/api/dept/{dept}/posts')
def create_dept_post(dept: str, req: DeptPostReq, username: str = Depends(require_admin), request: Request = None):
    """发布部门文章（仅管理员；支持发图）"""
    if dept not in _dept_names():
        raise HTTPException(404, '部门不存在')
    title = (req.title or '').strip()[:100]
    content = (req.content or '').strip()[:4000]
    if not title and not content and not req.images:
        raise HTTPException(400, '内容不能为空')
    imgs = []
    for u in (req.images or [])[:9]:
        imgs.append(_check_image_data_url(u))
    dbe('INSERT INTO dept_posts (dept, title, content, images, author) VALUES (?,?,?,?,?)',
        (dept, title, content, ';'.join(imgs), username))
    audit_log(username, client_ip(request), 'dept_post_create', dept,
              f'发布部门文章「{title or "无标题"}」', 'success')
    return {'ok': True}

@app.delete('/api/dept/posts/{pid}')
def delete_dept_post(pid: int, username: str = Depends(require_admin), request: Request = None):
    cur = dbq('SELECT id, dept FROM dept_posts WHERE id=?', (pid,))
    if not cur:
        raise HTTPException(404, '文章不存在')
    # 编辑锁（2026-11-12 补缺）：按部门加锁（新认领写完即释放）
    _lk = 'dept:' + cur[0]['dept']
    _fresh = _lock_oneshot(_lk, username, '部门主页', '删除发文')
    dbe('DELETE FROM dept_posts WHERE id=?', (pid,))
    audit_log(username, client_ip(request), 'dept_post_delete', cur[0]['dept'],
              f'删除文章 id={pid}', 'success')
    if _fresh:
        _lock_release(_lk, username)
    return {'ok': True}

# ---------------- API：公告栏 ----------------
class NoticeReq(BaseModel):
    scope: str = 'all'          # 'all' 或部门名
    title: str = ''
    content: str = ''
    enabled: int = 1
    sort: int = 0

@app.get('/api/notices')
def get_notices(username: str = Depends(require_auth)):
    """公告列表：全部公告 + 部门公告。登录即可读。"""
    rows = dbq('''SELECT id, scope, title, content, author, enabled, sort, created_at
                   FROM notices ORDER BY sort, id DESC''')
    return {'notices': [dict(r) for r in rows]}

@app.post('/api/notices')
def create_notice(req: NoticeReq, username: str = Depends(require_admin), request: Request = None):
    """新增公告（仅管理员）"""
    # T-267i102：字数限制（前后端同源）
    text_check_field('notice_title', req.title)
    text_check_field('notice_content', req.content)
    scope = (req.scope or 'all').strip() or 'all'
    if scope != 'all' and scope not in _dept_names():
        raise HTTPException(400, '公告范围必须是 all 或 ' + '/'.join(sorted(_dept_names())))
    title = (req.title or '').strip()[:100]
    content = (req.content or '').strip()[:2000]
    if not title and not content:
        raise HTTPException(400, '公告内容不能为空')
    dbe('INSERT INTO notices (scope, title, content, author, enabled, sort) VALUES (?,?,?,?,?,?)',
        (scope, title, content, username, 1 if req.enabled else 0, req.sort))
    audit_log(username, client_ip(request), 'notice_create', scope, title[:60], 'success')
    return {'ok': True}

@app.put('/api/notices/{nid}')
def update_notice(nid: int, req: NoticeReq, username: str = Depends(require_admin), request: Request = None):
    # T-267i102：字数限制（前后端同源）
    text_check_field('notice_title', req.title)
    text_check_field('notice_content', req.content)
    cur = dbq('SELECT id, scope FROM notices WHERE id=?', (nid,))
    if not cur:
        raise HTTPException(404, '公告不存在')
    # 编辑锁（2026-11-12）：公告编辑按单条加锁，key = notice:<nid>（新认领写完即释放）
    _lk = 'notice:' + str(nid)
    _fresh = _lock_oneshot(_lk, username, '公告', '编辑')
    scope = (req.scope or 'all').strip() or 'all'
    if scope != 'all' and scope not in _dept_names():
        raise HTTPException(400, '公告范围必须是 all 或 ' + '/'.join(sorted(_dept_names())))
    dbe('''UPDATE notices SET scope=?, title=?, content=?, enabled=?, sort=? WHERE id=?''',
        (scope, (req.title or '').strip()[:100], (req.content or '').strip()[:2000],
         1 if req.enabled else 0, req.sort, nid))
    audit_log(username, client_ip(request), 'notice_update', scope, f'id={nid}', 'success')
    if _fresh:
        _lock_release(_lk, username)
    return {'ok': True}

@app.delete('/api/notices/{nid}')
def delete_notice(nid: int, username: str = Depends(require_admin), request: Request = None):
    cur = dbq('SELECT id, scope FROM notices WHERE id=?', (nid,))
    if not cur:
        raise HTTPException(404, '公告不存在')
    # 编辑锁（2026-11-12 补缺）：按单条加锁（新认领写完即释放）
    _lk = 'notice:' + str(nid)
    _fresh = _lock_oneshot(_lk, username, '公告', '删除')
    dbe('DELETE FROM notices WHERE id=?', (nid,))
    audit_log(username, client_ip(request), 'notice_delete', cur[0]['scope'], f'id={nid}', 'success')
    if _fresh:
        _lock_release(_lk, username)
    return {'ok': True}

# ---------------- API：管理员账号管理 ----------------
class UserCreate(BaseModel):
    username: str
    password: str
    role: str = 'viewer'
    boards: str = '*'
    columns: str = '*'    # '*' 或 JSON {board_id:[column_id,...]}

class UserUpdateReq(BaseModel):
    role: Optional[str] = None
    boards: Optional[str] = None
    columns: Optional[str] = None
    password: Optional[str] = None

def norm_columns(raw: str) -> str:
    """校验并规范化 allowed_columns：'*' 或 JSON"""
    if not raw or raw.strip() == '*':
        return '*'
    try:
        obj = json.loads(raw)
        if not isinstance(obj, dict):
            raise ValueError('columns 必须是 JSON 对象')
        clean = {str(k): [str(x) for x in v] for k, v in obj.items() if v}
        return json.dumps(clean, ensure_ascii=False)
    except Exception:
        raise HTTPException(400, 'columns 格式应为 * 或 {"看板ID":["板块ID",...]}')

@app.get('/api/admin/users')
def admin_list_users(username: str = Depends(require_admin)):
    rows = dbq('SELECT username, role, allowed_boards, allowed_columns, created_at FROM users ORDER BY id')
    return {'users': [dict(r) for r in rows]}

@app.get('/api/admin/board-columns')
def admin_board_columns(username: str = Depends(require_admin)):
    """全部看板及其板块清单（供账号权限配置界面用）"""
    rows = dbq('SELECT DISTINCT board_id, board_name, column_id, column_name FROM cards WHERE deleted=0')
    boards = {}
    for r in rows:
        b = boards.setdefault(r['board_id'], {'board_name': r['board_name'], 'columns': {}})
        if r['column_id']:
            b['columns'][r['column_id']] = r['column_name']
    return {'boards': boards}

@app.post('/api/admin/users')
def admin_create_user(req: UserCreate, username: str = Depends(require_admin), request: Request = None):
    name = req.username.strip()
    if not name or not req.password:
        raise HTTPException(400, '账号和密码不能为空')
    if get_user(name):
        raise HTTPException(409, '账号已存在')
    if req.role not in ('viewer', 'editor', 'admin'):
        raise HTTPException(400, '角色必须是 viewer/editor/admin')
    # 分级权限（2026-11-02）：**配置「管理员」权限仅超级管理员可为**。
    # 管理员虽超脱于分层体系拥有全部权限，但不能授予他人管理员身份。
    if req.role == 'admin' and username != SUPER_ADMIN:
        raise PermError(E_ADMIN_ONLY,
                        '只有超级管理员可以授予管理员权限',
                        need_level=LV_SUPER, have_level=LV_ADMIN,
                        resource='user:' + name, op='assign_admin')
    boards = '*' if req.boards == '*' else ','.join(x for x in req.boards.split(',') if x)
    columns = norm_columns(req.columns)
    dbe('INSERT INTO users (username, password_hash, role, allowed_boards, allowed_columns) VALUES (?,?,?,?,?)',
        (name, hash_pw(req.password), req.role, boards, columns))
    log_action('__user__', username, 'user_create', f'{name}({req.role})')
    audit_log(username, client_ip(request), 'user_create', f'账号 {name}', f'新建登录账号（角色：{req.role}）', 'success')
    return {'ok': True}

@app.put('/api/admin/users/{name}')
def admin_update_user(name: str, req: UserUpdateReq, username: str = Depends(require_admin), request: Request = None):
    u = get_user(name)
    if not u:
        raise HTTPException(404, '账号不存在')
    # 编辑锁（2026-11-12）：账号编辑纳入账号锁，key = user:<username>（新认领写完即释放）
    _lk = 'user:' + name
    _fresh = _lock_oneshot(_lk, username, '账号', '编辑')
    if req.role is not None and req.role not in ('viewer', 'editor', 'admin'):
        raise HTTPException(400, '角色必须是 viewer/editor/admin')
    # 分级权限（2026-11-02）：**变更「管理员」权限仅超级管理员可为**。
    # · 把别人**升为** admin → 仅超管
    # · 把 admin **降级**为 editor/viewer → 仅超管（防止管理员互相踢）
    cur_role = (u.get('role') or '').strip()
    if req.role is not None and username != SUPER_ADMIN:
        if req.role == 'admin' or cur_role == 'admin':
            raise PermError(E_ADMIN_ONLY,
                            '只有超级管理员可以配置管理员权限',
                            need_level=LV_SUPER, have_level=LV_ADMIN,
                            resource='user:' + name, op='assign_admin')
    sets, vals = [], []
    if req.role is not None:
        sets.append('role=?'); vals.append(req.role)
    if req.boards is not None:
        b = '*' if req.boards == '*' else ','.join(x for x in req.boards.split(',') if x)
        sets.append('allowed_boards=?'); vals.append(b)
    if req.columns is not None:
        sets.append('allowed_columns=?'); vals.append(norm_columns(req.columns))
    if req.password:
        sets.append('password_hash=?'); vals.append(hash_pw(req.password))
    if sets:
        vals.append(name)
        dbe(f'UPDATE users SET {", ".join(sets)} WHERE username=?', vals)
        log_action('__user__', username, 'user_update', name)
        audit_log(username, client_ip(request), 'user_update', f'账号 {name}', '更新账号（角色/权限' + ('/密码' if req.password else '') + '）', 'success')
    if _fresh:
        _lock_release(_lk, username)
    return {'ok': True}

@app.delete('/api/admin/users/{name}')
def admin_delete_user(name: str, username: str = Depends(require_admin), request: Request = None):
    if name == username:
        raise HTTPException(400, '不能删除当前登录的管理员账号')
    # 编辑锁（2026-11-12 补缺）：账号被编辑中 → 409（新认领写完即释放）
    _lk = 'user:' + name
    _fresh = _lock_oneshot(_lk, username, '账号', '删除')
    res = dbe('DELETE FROM users WHERE username=?', (name,))
    if res.rowcount == 0:
        raise HTTPException(404, '账号不存在')
    log_action('__user__', username, 'user_delete', name)
    audit_log(username, client_ip(request), 'user_delete', f'账号 {name}', '删除登录账号', 'success')
    if _fresh:
        _lock_release(_lk, username)
    return {'ok': True}

# ---------------- API：跨看板移动 ----------------
class MoveReq(BaseModel):
    board_id: str
    column_id: str = ''
    column_name: str = ''

@app.put('/api/cards/{card_id}/move')
async def move_card(card_id: str, req: MoveReq, username: str = Depends(require_writer), request: Request = None):
    # T-239：综合追加人员（无原生身份）仅可查看与评论 —— 数据变更护栏
    if _syn_write_denied(username, card_id=card_id):
        raise HTTPException(403, '综合看板追加人员仅可查看与评论，如需编辑请联系负责人或管理员')
    # 编辑锁（2026-11-12 check→acquire）：被他人编辑中 → 409；新认领写完即释放
    _fresh = _lock_oneshot(card_id, username, '卡片', '移动')
    src_row = dbq('SELECT board_id FROM cards WHERE card_id=? AND deleted=0', (card_id,))
    if src_row:
        check_board_access(src_row[0]['board_id'], username)
    if not src_row:
        raise HTTPException(404, '卡片不存在或已删除')
    # 分级权限（2026-11-02）：移动事项 = 修改事项（事项负责人及以上）
    # ⚠️ 权限内核先于可见性校验（原因见 update_card 的同款说明）
    perm_check(username, perm_chain(card_id=card_id),
               OP_UPDATE, LV_CARD_OWNER, 'card:' + card_id)
    check_board_access(req.board_id, username)
    # 板块级校验：目标板块对当前账号不可见时拒绝移动
    check_column_access(req.board_id, req.column_id, username)
    # 目标看板是否存在
    tgt = dbq('SELECT board_id, board_name FROM cards WHERE board_id=? AND deleted=0 LIMIT 1', (req.board_id,))
    if not tgt:
        raise HTTPException(400, '目标看板不存在或不可见')
    dbe('UPDATE cards SET board_id=?, board_name=?, column_id=?, column_name=? WHERE card_id=? AND deleted=0',
        (req.board_id, tgt[0]['board_name'], req.column_id, req.column_name, card_id))
    # 子事项跟随父卡移动（保持同看板）
    dbe('UPDATE cards SET board_id=?, board_name=? WHERE parent_id=? AND deleted=0',
        (req.board_id, tgt[0]['board_name'], card_id))
    log_action(card_id, username, 'move', f'→ {tgt[0]["board_name"]}')
    audit_log(username, client_ip(request), 'move', f'卡片 {card_id}', f'移动到看板「{tgt[0]["board_name"]}」', 'success')
    await ws_mgr.broadcast({'type': 'card_update', 'card_id': card_id, 'by': username}, exclude=username)
    if _fresh:
        _lock_release(card_id, username)
    return {'ok': True}

# ---------------- API：导出 / 导入 ----------------
# xlsx 导出的列定义（与 TAPD 平台导出格式对齐，全部平铺，无合并单元格）
# 事项级导出列（一维表，每行一个事项）——2026-11-04 需求5
# 覆盖事项**关联的全部信息**：看板 / 板块 / 负责人 / 参与人 / 周数 /
# 日期类 / 描述类信息（除评论外）。
# ⚠️ 列名与 key 一一对应；key 为 cards 表列名或本文件内定义的派生列（_ 前缀）。
XLSX_COLUMNS = [
    ('事项名称',   'card_name',    40),
    ('事项编号',   'card_id',      18),
    ('所属看板',   'board_name',   22),
    ('所属板块',   'column_name',  18),
    ('板块年份',   '_col_year',    10),
    ('板块性质',   '_col_nature',  10),
    # T-234（2026-11-25 用户需求6）：板块类别补齐导出（board_columns.category，UI 综合看板在用）
    ('板块类别',   '_col_category', 14),
    ('板块负责人', '_col_owner',   12),
    ('板块完成情况', '_col_completion', 12),
    # 2026-11-17 #143：原「完成情况」改名「事项状态」并与 status_name 合并——
    # status_name 落库值 = statusText(status) 派生写入，与 _status_text 完全同义，
    # 保留派生列（权威源 status，不怕存量脏数据），删除 status_name 列
    ('事项状态',   '_status_text', 10),
    ('负责人',     'owner',        12),
    ('参与人',     'cc',           18),
    # 2026-11-17 #143 删除：关注人 follower（UI 无关注人功能，0 数据）、
    #   优先级 priority（新建/编辑弹窗均无此字段，存量 1 条）、
    #   标签 label（UI 无标签功能，382 条为 TAPD 同步时代存量）、
    #   归档状态 is_filed（UI 无归档功能，0 条）
    ('周数',       'week_no',      14),
    ('开始时间',   'begin',        14),
    ('截止时间',   'due',          14),
    ('创建时间',   'created',      18),
    ('修改时间',   'modified',     18),
    ('完成时间',   'completed',    14),
    # 2026-11-17 #143 新增：结算情况（T-191j 逾期结算，与前端 settleText 同口径）
    ('结算情况',   '_settle_text', 12),
    ('创建人',     'creator',      12),
    ('描述',       'description',  50),
    # 2026-11-17 #143 新增：待办任务（编辑弹窗「待办任务」，card_subtasks 表明细）
    ('待办任务',   '_subtasks_text', 40),
    # T-234（2026-11-25 用户需求6）：每周进展补齐导出（card_week_progress 表，按周聚合）
    ('每周进展',   '_wp_text',     40),
    ('是否子事项', '_is_sub',      10),
    ('父事项名称', '_parent_name', 24),
]

@app.get('/api/export/fields')
def export_fields(username: str = Depends(require_auth)):
    """导出字段清单（2026-11-06 #79）：字段选择弹窗的数据源。

    单一数据源 = XLSX_COLUMNS（与实际导出列同一份），前端不硬编码副本。
    """
    return {'fields': [{'title': t, 'key': k} for t, k, _w in XLSX_COLUMNS]}


# ---------------- 导出模板（2026-11-06 #80） ----------------
# 每用户独立；模板 = 名称 + 按序字段 key 列表 + 版式（当前仅 xlsx）。
# 「应用模板」= 前端把 fields 按序填进勾选 → 走 /api/export/xlsx?fields=...，
# 导出主链路零改动（与 #79 的字段选择完全兼容）。

def _validate_template_fields(fields):
    """校验并规范化模板字段：非空、全部合法、保序去重（相邻重复合并）。"""
    if not isinstance(fields, list):
        raise HTTPException(400, 'fields 必须是字段 key 列表')
    keys, seen = [], set()
    valid = {k for _t, k, _w in XLSX_COLUMNS}
    for f in fields:
        k = (str(f) or '').strip()
        if not k:
            continue
        if k not in valid:
            raise HTTPException(400, '未知的导出字段：' + k)
        if k not in seen:
            seen.add(k)
            keys.append(k)
    if not keys:
        raise HTTPException(400, '请至少选择一个导出字段')
    return keys

@app.get('/api/export/templates')
def list_export_templates(username: str = Depends(require_auth)):
    rows = dbq('SELECT id, name, fields, fmt, created_at, updated_at '
               'FROM export_templates WHERE username=? ORDER BY updated_at DESC, id DESC', (username,))
    tmap = {k: t for t, k, _w in XLSX_COLUMNS}
    out = []
    for r in rows:
        keys = [x for x in (r['fields'] or '').split(',') if x]
        out.append({'id': r['id'], 'name': r['name'], 'fields': keys, 'fmt': r['fmt'],
                    'titles': [tmap.get(k, k) for k in keys],
                    'created_at': r['created_at'], 'updated_at': r['updated_at']})
    return {'templates': out}

@app.post('/api/export/templates')
def create_export_template(req: dict, username: str = Depends(require_auth), request: Request = None):
    name = (req.get('name') or '').strip()
    if not name:
        raise HTTPException(400, '模板名称不能为空')
    # T-267i102：原为硬编码 50 → 改为按配置校验（注册表默认同步为 50，行为不变）
    text_check_field('export_tpl_name', name)
    keys = _validate_template_fields(req.get('fields'))
    if dbq('SELECT id FROM export_templates WHERE username=? AND name=?', (username, name)):
        raise HTTPException(409, '已存在同名模板「%s」' % name)
    cur = dbe('INSERT INTO export_templates (username, name, fields, fmt) VALUES (?,?,?,?)',
              (username, name, ','.join(keys), 'xlsx'))
    audit_log(username, client_ip(request), 'export_template_create',
              name, '新增导出模板（%d 个字段）' % len(keys), 'success')
    return {'ok': True, 'id': cur.lastrowid}

@app.put('/api/export/templates/{tid}')
def update_export_template(tid: int, req: dict, username: str = Depends(require_auth), request: Request = None):
    row = dbq('SELECT id, name FROM export_templates WHERE id=? AND username=?', (tid, username))
    if not row:
        raise HTTPException(404, '模板不存在')
    name = (req.get('name') or '').strip()
    if not name:
        raise HTTPException(400, '模板名称不能为空')
    # T-267i102：原为硬编码 50 → 改为按配置校验（注册表默认同步为 50，行为不变）
    text_check_field('export_tpl_name', name)
    keys = _validate_template_fields(req.get('fields'))
    dup = dbq('SELECT id FROM export_templates WHERE username=? AND name=? AND id<>?', (username, name, tid))
    if dup:
        raise HTTPException(409, '已存在同名模板「%s」' % name)
    dbe('UPDATE export_templates SET name=?, fields=?, updated_at=datetime(\'now\',\'localtime\') WHERE id=?',
        (name, ','.join(keys), tid))
    audit_log(username, client_ip(request), 'export_template_update',
              name, '修改导出模板（%d 个字段）' % len(keys), 'success')
    return {'ok': True}

@app.delete('/api/export/templates/{tid}')
def delete_export_template(tid: int, username: str = Depends(require_auth), request: Request = None):
    row = dbq('SELECT name FROM export_templates WHERE id=? AND username=?', (tid, username))
    if not row:
        raise HTTPException(404, '模板不存在')
    dbe('DELETE FROM export_templates WHERE id=?', (tid,))
    audit_log(username, client_ip(request), 'export_template_delete',
              row[0]['name'], '删除导出模板', 'success')
    return {'ok': True}


@app.get('/api/due_counts')
def due_counts(board_id: Optional[str] = None, status: Optional[str] = None,
               owner: Optional[str] = None, column: Optional[str] = None,
               q: Optional[str] = None, created_start: Optional[str] = None,
               created_end: Optional[str] = None, cc: Optional[str] = None,
               week: Optional[str] = None, person: Optional[str] = None,
               years: Optional[str] = None, board_ids: Optional[str] = None,
               username: str = Depends(require_auth)):
    """日历热力图数据（T-191 到期筛选）：当前筛选范围内各截止日期的到期事项数。

    接受与 /api/cards 相同的筛选参数（**除 due_dates 外**——本接口就是为日历
    提供候选热度，若叠加到期筛选本身会自证循环），权限口径同 /api/cards
    （user_allowed 双层可见性），只统计顶层事项。返回 {'counts': {'YYYY-MM-DD': n}}。
    """
    boards, columns = user_allowed(username)
    mine, _, _ = _filter_cards_for_user(
        username, boards, columns,
        board_id=board_id, board_ids=board_ids, status=status, owner=owner,
        column=column, q=q, created_start=created_start, created_end=created_end,
        cc=cc, week=week, person=person, years=years, level='top')
    counts = defaultdict(int)
    for r in mine:
        d = (r.get('due') or '').strip()[:10]
        if d:
            counts[d] += 1
    return {'counts': dict(counts)}


@app.get('/api/export/xlsx')
def export_xlsx(board_id: str = '', board_ids: str = '', status: str = '',
                owner: str = '', column: str = '', q: str = '',
                created_start: str = '', created_end: str = '',
                cc: str = '', week: str = '', person: str = '', years: str = '',
                due_dates: str = '',
                fields: str = '', card_ids: str = '',
                sort_keys: str = '', sort_dirs: str = '', pin_ids: str = '',
                username: str = Depends(require_auth), request: Request = None):
    """导出**当前筛选结果**的事项为 xlsx（.xlsx，一维表，每行一个事项）

    2026-11-04 需求5：
    - 导出对象 = **事项**（不是全局数据）；
    - **页面上的筛选条件对导出结果生效** —— 本接口接受与 /api/cards 完全相同的
      筛选参数（status / q / cc / person / week / created_start / created_end /
      years / board_id(s) / owner / column），并**复用 /api/cards 的同一套过滤逻辑**
      （见 _filter_cards_for_user）→ 页面看到什么就导出什么；
    - #161 导出勾选：card_ids 非空时仅导出这些事项 —— **在权限过滤之后取交集**，
      不可见/已删除的 id 静默剔除（导出范围永远 ⊆ 用户可见范围）；
    - 字段涵盖事项关联的全部信息（看板 / 板块 / 负责人 / 参与人 / 周数 /
      日期类 / 描述类信息，**除评论外**）；
    - 仍受用户可见性约束（看板 + 板块双层过滤）；
    - 全平铺结构，**不使用任何合并单元格**；表头加粗居中、首行冻结、自动筛选。
    """
    import io
    from openpyxl import Workbook
    from openpyxl.styles import Font, Alignment, PatternFill, Border, Side
    from openpyxl.utils import get_column_letter

    boards, columns = user_allowed(username)
    # 指定看板时做交集校验：不在可见范围内的看板按不可见处理
    target_boards = None
    if board_id:
        if boards is None:
            target_boards = {board_id}
        elif board_id in boards:
            target_boards = {board_id}
        else:
            target_boards = set()
    elif board_ids:
        _bs = {x.strip() for x in board_ids.split(',') if x.strip()}
        if boards is not None:
            _bs = {b for b in _bs if b in boards}
        target_boards = _bs or set()
    # ★ 复用 /api/cards 的同一套过滤逻辑 → 页面筛选条件对导出结果生效
    cards, _week_opts, _col_hits = _filter_cards_for_user(
        username, boards, columns,
        board_id=board_id, board_ids=board_ids, status=status, owner=owner,
        column=column, q=q, created_start=created_start, created_end=created_end,
        cc=cc, week=week, person=person, years=years, due_dates=due_dates,
        board_set=target_boards)
    # #161 导出勾选：与勾选清单取交集（交集在权限过滤之后 → 不可见 id 无法借道导出）
    if (card_ids or '').strip():
        want = {x.strip() for x in card_ids.split(',') if x.strip()}
        cards = [c for c in cards if c.get('card_id') in want]
    # #205y（2026-11-18）：导出结果同步页面「排序设定」的**事项**配置 ——
    #   sort_keys = 勾选的字段清单（逗号分隔，数组顺序 = 优先级，先勾选的优先级最高）；
    #   sort_dirs = 各字段 asc/desc（与 sort_keys 一一对应）；
    #   pin_ids   = 用户个人置顶且已勾选的事项 → 恒排最前（置顶不受排序配置影响，
    #               与前端 cmpCard 的公共首级口径一致）。
    # 日期空值恒排最后；配置字段全同分时按创建时间降序兜底（与前端一致）。
    import functools

    def _ts(s):
        s = str(s or '').strip()
        if not s:
            return None
        from datetime import datetime
        for fmt in ('%Y-%m-%d %H:%M:%S', '%Y-%m-%d %H:%M', '%Y-%m-%d'):
            try:
                return datetime.strptime(s, fmt).timestamp()
            except ValueError:
                pass
        return None

    _sk = [x.strip() for x in (sort_keys or '').split(',')
           if x.strip() in ('begin', 'due', 'created')]
    _sd = [x.strip() for x in (sort_dirs or '').split(',')]
    _pins = [x.strip() for x in (pin_ids or '').split(',') if x.strip()]
    _pinset = {p: i for i, p in enumerate(_pins)}

    # T-234（2026-11-25）：板块元信息提前装载 —— 排序比较需要 nature/category（板块维度字段），
    # 派生列也需要（板块年份/性质/类别/完成情况）→ 一次查询两处共用。
    _colmap = {}
    for r in dbq('SELECT board_id, column_name, year, nature, category, owner, completion '
                 'FROM board_columns'):
        _colmap[(r['board_id'], r['column_name'])] = r
    for c in cards:
        _cm = _colmap.get((c.get('board_id'), c.get('column_name') or ''))
        c['_col_nature'] = (_cm['nature'] if _cm else '') or ''
        c['_col_category'] = (_cm['category'] if _cm else '') or ''
        c['_col_completion'] = (_cm['completion'] if _cm else '') or ''

    # T-234：排序新增【状态】【性质】【类别】枚举维度（与前端 SORT_ENUM 同值域）——
    # 枚举值 → 权重；未知值排枚举之后（= 枚举长度）。nature/category 取板块维度值。
    _ENUM_W = {
        'status': {'notstarted': 0, 'progressing': 1, 'done': 2, 'open': 3},
        # T-267i397：性质/类别权重取【维度配置】顺序（增删改名后排序同步）
        'nature': {v: i for i, v in enumerate(_col_natures())},
        'category': {v: i for i, v in enumerate(_col_categories())},
    }
    _ENUM_KEY = {'status': 'status', 'nature': '_col_nature', 'category': '_col_category'}

    def _w_of(c, k):
        W = _ENUM_W.get(k)
        if not W:
            return None
        v = str(c.get(_ENUM_KEY[k]) or '')
        return W.get(v, len(W))

    def _cmp(x, y):
        px = _pinset.get(x.get('card_id') or '', 10 ** 9)
        py = _pinset.get(y.get('card_id') or '', 10 ** 9)
        if px != py:
            return -1 if px < py else 1          # 置顶恒排最前
        for i, k in enumerate(_sk):
            d = -1 if (i < len(_sd) and _sd[i] == 'desc') else 1
            wx, wy = _w_of(x, k), _w_of(y, k)
            if wx is not None:                    # 枚举维度：权重比较
                if wx != wy:
                    return (-d if wx < wy else d)
                continue
            tx, ty = _ts(x.get(k)), _ts(y.get(k))
            if (tx is None) != (ty is None):
                return 1 if tx is None else -1   # 空值恒排最后
            if tx != ty:
                return (-d if tx < ty else d)    # 升/降序
        sx, sy = str(x.get('created') or ''), str(y.get('created') or '')
        if sx != sy:
            return 1 if sx < sy else -1          # 兜底：创建时间降序
        return 0

    if _sk or _pins:
        cards.sort(key=functools.cmp_to_key(_cmp))
    else:
        # 稳定排序：按开始时间、卡片名，保证多次导出一致（未配置排序时的兜底）
        cards.sort(key=lambda c: (str(c.get('begin') or ''), str(c.get('card_name') or '')))
    _pmap = {}
    _pids = [c.get('parent_id') for c in cards if c.get('parent_id')]
    if _pids:
        _marks = ','.join('?' * len(_pids))
        for r in dbq('SELECT card_id, card_name FROM cards WHERE card_id IN (%s)' % _marks, _pids):
            _pmap[r['card_id']] = r['card_name']
    # 待办任务明细（2026-11-17 #143：编辑弹窗「待办任务」，card_subtasks 表）
    _stmap = {}
    _cids = [c.get('card_id') for c in cards]
    if _cids:
        _marks = ','.join('?' * len(_cids))
        for r in dbq('SELECT card_id, title, done FROM card_subtasks '
                     'WHERE card_id IN (%s) ORDER BY card_id, sort, id' % _marks, _cids):
            _stmap.setdefault(r['card_id'], []).append(r)
    for c in cards:
        _cm = _colmap.get((c.get('board_id'), c.get('column_name') or ''))
        c['_col_year'] = (_cm['year'] if _cm else '') or ''
        c['_col_owner'] = (_cm['owner'] if _cm else '') or ''
        c['_col_completion'] = _completion_text((_cm['completion'] if _cm else '') or 'open')
        c['_status_text'] = _status_text(c.get('status'))
        c['_is_sub'] = '是' if c.get('parent_id') else '否'
        c['_parent_name'] = _pmap.get(c.get('parent_id') or '', '')
        # 结算情况（T-191j，与前端 settleText 同口径）：已完成事项的逾期结算
        _od = c.get('overdue_days')
        if _od is None or _od == '':
            c['_settle_text'] = ''
        else:
            try:
                _n = int(_od)
                c['_settle_text'] = ('逾期%d天' % _n) if _n > 0 else (('提前%d天' % -_n) if _n < 0 else '按时完成')
            except (TypeError, ValueError):
                c['_settle_text'] = ''
        # 待办任务明细：√ 已完成 / □ 未完成，换行分隔
        _sts = _stmap.get(c.get('card_id') or '', [])
        c['_subtasks_text'] = '\n'.join(
            ('√ ' if r['done'] else '□ ') + (r['title'] or '') for r in _sts)
    # 每周进展（T-234 2026-11-25 用户需求6：card_week_progress 表聚合导出）——
    # 按周数原文逐行「【周】内容」，换行分隔；周数据按 week 字典序（同周多条 = 一次保存覆盖，不应出现）
    _wpmap = {}
    if _cids:
        _marks = ','.join('?' * len(_cids))
        for r in dbq('SELECT card_id, week, content FROM card_week_progress '
                     'WHERE card_id IN (%s) ORDER BY card_id, week' % _marks, _cids):
            _wpmap.setdefault(r['card_id'], []).append(r)
    for c in cards:
        c['_wp_text'] = '\n'.join(
            '【%s】%s' % (r['week'], r['content'] or '') for r in _wpmap.get(c.get('card_id') or '', []))

    wb = Workbook()
    ws = wb.active
    ws.title = 'Board_list'

    header_font = Font(bold=True, size=11)
    header_align = Alignment(horizontal='center', vertical='center')
    header_fill = PatternFill('solid', fgColor='F2F2F2')
    thin = Side(style='thin', color='D0D0D0')
    cell_border = Border(left=thin, right=thin, top=thin, bottom=thin)
    body_align = Alignment(vertical='top', wrap_text=True)

    # 字段选择（2026-11-06 #79）：fields = 逗号分隔的列 key，**顺序 = 用户勾选顺序**；
    # 未提供（旧入口兼容）→ 全部字段按默认顺序。未知 key 直接拒绝（fail-fast，
    # 避免拼错字段名静默少列）；解析后为空 = 前端未勾选兜底 → 400。
    cols = XLSX_COLUMNS
    if fields:
        keys = [x.strip() for x in fields.split(',') if x.strip()]
        kmap = {k: (t, k, w) for t, k, w in XLSX_COLUMNS}
        unknown = [k for k in keys if k not in kmap]
        if unknown:
            raise HTTPException(400, '未知的导出字段：' + ', '.join(unknown))
        if not keys:
            raise HTTPException(400, '请至少勾选一个导出字段')
        cols = [kmap[k] for k in keys]

    # 表头
    for idx, (title, _key, _w) in enumerate(cols, start=1):
        c = ws.cell(row=1, column=idx, value=title)
        c.font = header_font
        c.alignment = header_align
        c.fill = header_fill
        c.border = cell_border

    # 数据行（逐格写入，不做任何单元格合并）
    for r, card in enumerate(cards, start=2):
        for idx, (_title, key, _w) in enumerate(cols, start=1):
            val = card.get(key)
            if val is None:
                val = ''
            c = ws.cell(row=r, column=idx, value=val)
            c.alignment = body_align
            c.border = cell_border

    # 列宽
    for idx, (_title, _key, width) in enumerate(cols, start=1):
        ws.column_dimensions[get_column_letter(idx)].width = width

    # 冻结首行 + 自动筛选（增强可读性，不涉及合并）
    ws.freeze_panes = 'A2'
    if cards:
        ws.auto_filter.ref = f'A1:{get_column_letter(len(cols))}{len(cards) + 1}'

    # 落盘到内存
    buf = io.BytesIO()
    wb.save(buf)
    buf.seek(0)

    audit_log(username, client_ip(request), 'export', '数据导出',
              f'导出 xlsx：卡片 {len(cards)} 张', 'success')

    # 文件名沿用 TAPD 命名习惯：看板名_YYYYMMDDHHMMSS.xlsx
    ts = time.strftime('%Y%m%d%H%M%S')
    names = sorted({c.get('board_name') or '' for c in cards if c.get('board_name')})
    if len(names) == 1:
        board_label = names[0]
    elif names:
        board_label = f'{len(names)}个看板'
    else:
        board_label = '全部看板'
    safe = re.sub(r'[\\/:*?"<>|]', '_', board_label)
    filename = f'事项_{safe}_{ts}.xlsx'
    # RFC 5987 编码，兼容中文文件名
    from urllib.parse import quote
    disposition = f"attachment; filename*=UTF-8''{quote(filename)}"

    return Response(
        content=buf.getvalue(),
        media_type='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
        headers={'Content-Disposition': disposition},
    )


@app.get('/api/export')
def export_data(username: str = Depends(require_admin), request: Request = None):
    """备份：导出**整个架构下的全部数据**为 JSON（2026-11-04 需求4）

    ⚠️ 语义变更：此前只导出「当前用户可见范围」的数据 → 恢复时会丢数据。
    现在备份/恢复面向**全局**：看板 / 板块 / 事项 / 子事项 / 成员 / 架构节点
    全部导出，与操作者的可见范围无关（备份/恢复是管理员级操作）。

    仍**不包含**账号与密码（users 表）—— 账号体系独立管理，不随数据快照覆盖。
    """
    cards = [dict(r) for r in dbq('SELECT * FROM cards WHERE deleted=0')]
    teams = [dict(r) for r in dbq(
        'SELECT id, name, workgroups, account, created_at FROM team_members ORDER BY id')]
    subtasks = [dict(r) for r in dbq(
        'SELECT id, card_id, title, done, sort, done_by, done_at, created_by, created_at, parent_id '
        'FROM card_subtasks ORDER BY card_id, sort')]
    boards = [dict(r) for r in dbq('SELECT * FROM boards ORDER BY sort, board_id')]
    columns = [dict(r) for r in dbq('SELECT * FROM board_columns ORDER BY id')]
    board_cfg = [dict(r) for r in dbq('SELECT * FROM board_config ORDER BY id')]
    # 组织架构（节点树 + 任职关系）—— 备份的一部分
    org_nodes = [dict(r) for r in dbq('SELECT * FROM org_nodes ORDER BY id')]
    org_apps = [dict(r) for r in dbq('SELECT * FROM org_appointments ORDER BY id')]
    workgroups = [dict(r) for r in dbq('SELECT * FROM workgroups ORDER BY id')]
    audit_log(username, client_ip(request), 'export', '数据导出',
              f'导出全局备份：事项 {len(cards)} 张、板块 {len(columns)} 个、'
              f'看板 {len(boards)} 个、子事项 {len(subtasks)} 条、成员 {len(teams)} 人', 'success')
    return {'exported_at': time.strftime('%Y-%m-%d %H:%M:%S'),
            'exported_by': username,
            'scope': 'global',
            'boards': boards,
            'columns': columns,
            'board_config': board_cfg,
            'cards': cards,
            'subtasks': subtasks,
            'team': teams,
            'org_nodes': org_nodes,
            'org_appointments': org_apps,
            'workgroups': workgroups}

class ImportReq(BaseModel):
    cards: List[dict] = []
    subtasks: List[dict] = []
    team: List[dict] = []
    # 2026-11-04 需求4：恢复面向全局 → 看板 / 板块 / 板块配置 / 组织架构
    boards: List[dict] = []
    columns: List[dict] = []
    board_config: List[dict] = []
    org_nodes: List[dict] = []
    org_appointments: List[dict] = []
    workgroups: List[dict] = []

@app.post('/api/import')
async def import_data(req: ImportReq, username: str = Depends(require_admin), request: Request = None):
    """恢复：覆盖式还原 JSON 备份（2026-11-04 需求4 —— 全局快照）

    覆盖范围：事项 / 子事项 / 成员 / 看板 / 板块 / 板块配置 / 组织架构节点与任职。
    ⚠️ 不涉及账号与密码（users 表）—— 账号体系独立管理。
    """
    if not (req.cards or req.team or req.subtasks or req.boards or req.columns
            or req.board_config or req.org_nodes or req.workgroups):
        raise HTTPException(400, '导入内容为空')
    conn = get_conn()
    try:
        # ---- 看板 ----
        if req.boards:
            conn.execute('DELETE FROM boards')
            for b in req.boards:
                if not b.get('board_id'):
                    continue
                cols = [k for k in ('board_id', 'board_name', 'workspace_id', 'owner',
                                    'participants', 'sort', 'created_at', 'copy_from')
                        if k in b]
                conn.execute(f'INSERT OR REPLACE INTO boards ({",".join(cols)}) '
                             f'VALUES ({",".join("?"*len(cols))})',
                             [b[k] for k in cols])
        # ---- 板块 ----
        if req.columns:
            conn.execute('DELETE FROM board_columns')
            for c in req.columns:
                if not c.get('col_key'):
                    continue
                cols = [k for k in ('col_key', 'column_id', 'board_id', 'column_name',
                                    'created_at', 'creator', 'nature', 'year', 'pinned',
                                    'copy_from', 'owner', 'participants', 'completion',
                                    'due_date')
                        if k in c]
                conn.execute(f'INSERT OR REPLACE INTO board_columns ({",".join(cols)}) '
                             f'VALUES ({",".join("?"*len(cols))})',
                             [c[k] for k in cols])
            # 板块评论/操作记录按 col_key 挂靠（T-0188；操作记录 2026-11-13）
            # —— 导入替换后清掉失联数据
            conn.execute('DELETE FROM column_comments WHERE col_key NOT IN (SELECT col_key FROM board_columns)')
            conn.execute('DELETE FROM column_actions WHERE col_key NOT IN (SELECT col_key FROM board_columns)')
        # ---- 板块配置 ----
        if req.board_config:
            conn.execute('DELETE FROM board_config')
            for bc in req.board_config:
                cols = [k for k in ('board_id', 'dept', 'dept_node_id', 'status',
                                    'remark', 'created_at') if k in bc]
                if not cols:
                    continue
                conn.execute(f'INSERT OR REPLACE INTO board_config ({",".join(cols)}) '
                             f'VALUES ({",".join("?"*len(cols))})',
                             [bc[k] for k in cols])
        # ---- 工作组（架构兼容视图）----
        if req.workgroups:
            conn.execute('DELETE FROM workgroups')
            for w in req.workgroups:
                if not w.get('name'):
                    continue
                cols = [k for k in ('id', 'name', 'parent_id', 'leader', 'function',
                                    'boards', 'created_at') if k in w]
                conn.execute(f'INSERT OR REPLACE INTO workgroups ({",".join(cols)}) '
                             f'VALUES ({",".join("?"*len(cols))})',
                             [w[k] for k in cols])
        # ---- 组织架构节点 + 任职 ----
        if req.org_nodes:
            conn.execute('DELETE FROM org_appointments')
            conn.execute('DELETE FROM org_nodes')
            for n in req.org_nodes:
                if not n.get('name'):
                    continue
                cols = [k for k in ('id', 'name', 'node_type', 'parent_id', 'wg_id',
                                    'is_anchor', 'function', 'sort', 'created_at',
                                    'owner', 'participants') if k in n]
                conn.execute(f'INSERT OR REPLACE INTO org_nodes ({",".join(cols)}) '
                             f'VALUES ({",".join("?"*len(cols))})',
                             [n[k] for k in cols])
            for a in req.org_appointments:
                cols = [k for k in ('id', 'node_id', 'member_id', 'role_key',
                                    'is_primary', 'created_at') if k in a]
                if not cols:
                    continue
                conn.execute(f'INSERT OR REPLACE INTO org_appointments ({",".join(cols)}) '
                             f'VALUES ({",".join("?"*len(cols))})',
                             [a[k] for k in cols])
        # ---- 事项 ----
        if req.cards:
            conn.execute('UPDATE cards SET deleted=1')
            for c in req.cards:
                if not c.get('card_id'):
                    continue
                cols = [k for k in CARD_FIELDS if k in c]
                if not cols:
                    continue
                _vals = [c[k] for k in cols]
                # T-267i430：恢复备份时人员字段也归一到账号（旧备份里存的是姓名）
                for _i, _k in enumerate(cols):
                    if _k in ('owner', 'cc', 'follower'):
                        _vals[_i] = _p_accs(_vals[_i])
                conn.execute(f'INSERT OR REPLACE INTO cards ({",".join(cols)}) VALUES ({",".join("?"*len(cols))})',
                             _vals)
            # 清掉旧子事项，恢复导入的子事项
            conn.execute('DELETE FROM card_subtasks')
            for s in req.subtasks:
                if not s.get('card_id'):
                    continue
                conn.execute(
                    'INSERT INTO card_subtasks (id, card_id, title, done, sort, done_by, done_at, created_by, created_at, parent_id) '
                    'VALUES (?,?,?,?,?,?,?,?,?,?)',
                    (s.get('id', 0), s['card_id'], s.get('title', ''),
                     1 if s.get('done') else 0, s.get('sort', 0),
                     s.get('done_by', ''), s.get('done_at', ''),
                     s.get('created_by', ''), s.get('created_at', '') or time.strftime('%Y-%m-%d %H:%M:%S'),
                     s.get('parent_id', 0)))
        # ---- 成员 ----
        if req.team:
            conn.execute('DELETE FROM team_members')
            for n in req.team:
                name = n.get('name') if isinstance(n, dict) else n
                if name and str(name).strip():
                    conn.execute(
                        'INSERT INTO team_members (id, name, workgroups, account, created_at) '
                        'VALUES (?,?,?,?,?)',
                        (n.get('id', 0) if isinstance(n, dict) else 0, str(name).strip(),
                         (n.get('workgroups', '') if isinstance(n, dict) else ''),
                         (n.get('account', '') if isinstance(n, dict) else ''),
                         (n.get('created_at', '') if isinstance(n, dict) else '')
                         or time.strftime('%Y-%m-%d %H:%M:%S')))
        conn.commit()
    except Exception:
        # 连接是线程内复用的：出错必须回滚，否则未提交事务会留给该线程的后续请求
        try:
            conn.rollback()
        except Exception:
            pass
        raise
    log_action('__import__', username, 'import',
               f'cards={len(req.cards)} team={len(req.team)} columns={len(req.columns)}')
    audit_log(username, client_ip(request), 'import', '数据导入',
              f'恢复全局备份：事项 {len(req.cards)} 张、板块 {len(req.columns)} 个、'
              f'看板 {len(req.boards)} 个、子事项 {len(req.subtasks)} 条、成员 {len(req.team)} 人',
              'success')
    await ws_mgr.broadcast({'type': 'card_update', 'card_id': '*', 'by': username})
    return {'ok': True, 'cards': len(req.cards), 'team': len(req.team),
            'columns': len(req.columns), 'boards': len(req.boards)}

# ---------------- API：从 xlsx 导入 TAPD 数据 ----------------
# 模板列（第一行为表头，列名即 TAPD 字段名）：
#   必填：card_name（事项名称）、board_name（所属看板）
#   选填：card_id / board_id / column_id / column_name / workspace_id / status /
#         status_name / creator / owner / cc / follower / begin / due /
#         completed / created / modified / description / label / b_sort
# 行为：追加式导入（已有数据不动），同 card_id 视为同一条则更新。
# 与 /api/import（JSON 覆盖式恢复）语义不同，两者并存。

# 模板中允许用户填写的列 -> cards 表列
XLSX_IMPORT_COLS = [
    'card_id', 'board_id', 'board_name', 'column_id', 'column_name', 'workspace_id',
    'card_name', 'status', 'status_name', 'priority', 'creator', 'owner', 'cc',
    'follower', 'begin', 'due', 'completed', 'created', 'modified', 'description',
    'label', 'b_sort', 'entity_type', 'cover_setted', 'is_filed', 'comments',
    'column_sort', 'board_status', 'board_creator',
]
XLSX_REQUIRED = ['card_name', 'board_name']

# 导入模板列（2026-11-06 #86）：移除全部 ID/编码类列（事项ID/看板ID/板块ID/工作空间ID）——
# 上传后编号由系统自动生成；xlsx 导入为**仅新增**，不再支持按 ID 覆盖/更新已有记录。
# 旧文件即使带 ID 列，导入时也会被忽略（向后兼容，不报错）。
XLSX_TEMPLATE_COLS = [c for c in XLSX_IMPORT_COLS
                      if c not in ('card_id', 'board_id', 'column_id', 'workspace_id')]

# 中文表头（模板展示用）+ 反向别名表（导入时兼容中英文两种表头）
XLSX_COL_LABELS = {
    'card_id': '事项ID',
    'board_id': '看板ID',
    'board_name': '所属看板名称',
    'column_id': '板块ID',
    'column_name': '板块名称',
    'workspace_id': '工作空间ID',
    'card_name': '事项名称',
    'status': '状态',
    'status_name': '状态显示名',
    'priority': '优先级',
    'creator': '创建人',
    'owner': '负责人',
    'cc': '知会人',
    'follower': '关注人',
    'begin': '开始日期',
    'due': '截止日期',
    'completed': '完成时间',
    'created': '创建时间',
    'modified': '修改时间',
    'description': '详细描述',
    'label': '标签',
    'b_sort': '排序值',
    'entity_type': '实体类型',
    'cover_setted': '是否有封面',
    'is_filed': '是否归档',
    'comments': '评论数',
    'column_sort': '板块排序值',
    'board_status': '看板状态',
    'board_creator': '看板创建人',
}


def _build_header_aliases():
    """表头别名表：中文名 / 英文名 / 去下划线英文名 → 内部字段名"""
    al = {}
    for k, v in XLSX_COL_LABELS.items():
        for key in (v, v.replace(' ', ''), k, k.replace('_', '')):
            al[str(key).strip().lower()] = k
    return al


XLSX_HEADER_ALIASES = _build_header_aliases()


def norm_xlsx_header(h):
    """归一化表头：去掉必填标记与空白，再查别名表（查不到就原样返回）"""
    s = str(h or '').strip()
    if not s:
        return ''
    # 去掉「*」「必填」「（必填）」等标注
    for junk in ('（必填）', '(必填)', '必填', '*', '＊'):
        s = s.replace(junk, '')
    s = s.strip().lower()
    s = re.sub(r'[\s_\-]+', '', s)
    return XLSX_HEADER_ALIASES.get(s, s)

# 状态归一：用户可能填中文「已完成」，转成系统内部状态值
XLSX_STATUS_MAP = {
    '已完成': 'done', '完成': 'done', 'done': 'done', '已关闭': 'done', 'closed': 'done',
    '进行中': 'progressing', '处理中': 'progressing', 'progressing': 'progressing',
    '未开始': 'notstarted', '待处理': 'open', 'open': 'open', '未完成': 'open', 'todo': 'open',   # #205o「未开始」独立成态
}

@app.get('/api/import/template')
def download_import_template(username: str = Depends(require_super)):
    """下载 TAPD 数据导入模板（.xlsx），含表头 + 字段说明 + 2 行示例

    2026-11-17 #143：随导入功能一并收缩至超级管理员（模板是导入流程入口）。
    """
    from openpyxl import Workbook
    from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
    from openpyxl.utils import get_column_letter
    from urllib.parse import quote
    import io

    notes = {
        'card_name': '事项名称（必填）',
        'board_name': '所属看板名称（必填）',
        'card_id': '事项 ID（留空自动生成；与库中已有 ID 相同则更新该条）',
        'board_id': '看板 ID（留空自动生成）',
        'column_name': '板块名称（如 2026年第1/2周）',
        'column_id': '板块 ID',
        'workspace_id': 'TAPD 工作空间 ID',
        'status': '状态（open/progressing/done，也接受 已完成/进行中/未开始）',
        'status_name': '状态显示名（留空按状态自动生成）',
        'creator': '创建人',
        'owner': '负责人（多人用分号分隔）',
        'cc': '知会人（分号分隔）',
        'follower': '关注人（分号分隔）',
        'begin': '开始日期（YYYY-MM-DD）',
        'due': '截止日期（YYYY-MM-DD）',
        'completed': '完成时间',
        'created': '创建时间',
        'modified': '修改时间',
        'description': '详细描述',
        'label': '标签',
        'priority': '优先级',
        'b_sort': '排序值（数字）',
        'entity_type': '实体类型（默认 BoardCard）',
        'cover_setted': '是否有封面（0/1）',
        'is_filed': '是否归档（0/1）',
        'comments': '评论数',
        'column_sort': '板块排序值',
        'board_status': '看板状态（默认 open）',
        'board_creator': '看板创建人',
    }

    wb = Workbook()
    # Sheet1：导入数据（中文表头；必填列红色底 + 星号标注）
    ws = wb.active
    ws.title = '导入数据'
    headers = [(XLSX_COL_LABELS.get(c, c) + (' *' if c in XLSX_REQUIRED else ''))
               for c in XLSX_TEMPLATE_COLS]
    ws.append(headers)
    # 提示样式校准（2026-11-06 #82-3）：与最新导出规范（#79 xlsx）统一 ——
    # 浅灰表头 F2F2F2 + 深色粗体字 + D0D0D0 细边框；必填列不再用红底重涂抹，
    # 改为「红字 + * 号」标注（与字段说明页的必填口径一致）
    hdr_fill = PatternFill('solid', fgColor='F2F2F2')
    req_color = 'B42318'                                 # 必填列：红字标注
    hdr_font = Font(bold=True, color='1F1F1F', size=11)
    thin = Side(style='thin', color='D0D0D0')
    border = Border(left=thin, right=thin, top=thin, bottom=thin)
    for i, c in enumerate(XLSX_TEMPLATE_COLS, 1):
        cell = ws.cell(1, i)
        required = c in XLSX_REQUIRED
        cell.fill = hdr_fill
        cell.font = Font(bold=True, color=(req_color if required else '1F1F1F'), size=11)
        cell.alignment = Alignment(horizontal='center', vertical='center')
        cell.border = border
        ws.column_dimensions[get_column_letter(i)].width = 20 if required else 14
    ws.row_dimensions[1].height = 22
    # 两行示例 —— 用字典构造再按 COLS 顺序取值，避免手写列表导致列错位
    sample_a = {
        'card_name': '示例-事项A', 'board_name': '示例看板（2026年度）',
        'column_name': '2026年第1/2周（1.4-1.9）', 'status': 'open', 'status_name': '未开始',
        'creator': '张三', 'owner': '张三', 'begin': '2026-01-04', 'due': '2026-01-10',
        'created': '2026-01-02 09:00:00', 'modified': '2026-01-02 09:00:00',
        'description': '这是详细描述，可留空', 'b_sort': '1',
    }
    sample_b = {
        'card_name': '示例-事项B', 'board_name': '示例看板（2026年度）',
        'column_name': '2026年第1/2周（1.4-1.9）', 'status': 'done', 'status_name': '已完成',
        'creator': '李四', 'owner': '王五', 'begin': '2026-01-05', 'due': '2026-01-12',
        'completed': '2026-01-11 17:30:00', 'created': '2026-01-02 09:00:00',
        'modified': '2026-01-02 09:00:00', 'b_sort': '2',
    }
    for smp in (sample_a, sample_b):
        ws.append([smp.get(c, '') for c in XLSX_TEMPLATE_COLS])
    ws.freeze_panes = 'A2'
    ws.auto_filter.ref = ws.dimensions

    # Sheet2：字段说明
    ws2 = wb.create_sheet('字段说明')
    ws2.append(['列名', '是否必填', '说明'])
    for i, h in enumerate(['列名', '是否必填', '说明'], 1):
        cell = ws2.cell(1, i)
        cell.fill = hdr_fill
        cell.font = hdr_font
        cell.alignment = Alignment(horizontal='center', vertical='center')
        cell.border = border
    ws2.column_dimensions['A'].width = 20
    ws2.column_dimensions['B'].width = 12
    ws2.column_dimensions['C'].width = 56
    for col in XLSX_TEMPLATE_COLS:
        req = '必填' if col in XLSX_REQUIRED else '选填'
        label = XLSX_COL_LABELS.get(col, col)
        ws2.append([label + (' *' if col in XLSX_REQUIRED else ''), req, notes.get(col, '')])
    for r in range(2, ws2.max_row + 1):
        for c in range(1, 4):
            ws2.cell(r, c).border = border
            ws2.cell(r, c).alignment = Alignment(vertical='center')
        if ws2.cell(r, 2).value == '必填':
            ws2.cell(r, 2).font = Font(bold=True, color='B42318')
            ws2.cell(r, 1).font = Font(bold=True, color='B42318')

    # Sheet3：使用说明
    ws3 = wb.create_sheet('使用说明')
    for line in [
        ['TAPD 数据导入模板 · 使用说明'],
        [''],
        ['1. 填写「导入数据」工作表，第一行表头请勿修改、勿增删列。'],
        ['2. 表头为中文；带 * 号（红字）的列是必填列，只有两列：'],
        ['   「事项名称 *」和「所属看板名称 *」，其余均可留空。'],
        ['3. 负责人 / 知会人 / 关注人 多人时用英文分号 ; 分隔。'],
        ['4. 导入为「仅新增」：每行都会生成一条新事项，编号由系统自动分配；'],
        ['   不会覆盖或修改库中已有的任何数据（含同名的看板与板块）。'],
        ['5. 看板按名称匹配：同名看板直接向其追加事项；不存在则自动登记到'],
        ['   「看板管理」，归属部门稍后可在那边指定。'],
        ['6. 日期建议统一用 YYYY-MM-DD；Excel 单元格格式设为文本以免被自动转换。'],
        ['7. 以「示例」开头的事项名 / 看板名会被自动跳过，不会导入真实数据。'],
        ['8. 表头兼容英文写法（如 card_name / board_name）；旧文件中的 ID 类'],
        ['   列（事项ID/看板ID等）会被忽略，不影响导入。'],
        [''],
        ['示例数据为占位内容，正式导入前可自行删除（留着也不会被导入）。'],
    ]:
        ws3.append(line)
    ws3.column_dimensions['A'].width = 92
    ws3['A1'].font = Font(bold=True, size=12, color='002D74')
    ws3.row_dimensions[1].height = 24

    buf = io.BytesIO()
    wb.save(buf)
    buf.seek(0)
    fn = 'TAPD数据导入模板_%s.xlsx' % time.strftime('%Y%m%d%H%M%S')
    return Response(
        content=buf.getvalue(),
        media_type='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
        headers={'Content-Disposition': "attachment; filename*=UTF-8''%s" % quote(fn, safe='')}
    )

@app.post('/api/import/xlsx')
async def import_xlsx(request: Request, username: str = Depends(require_super)):
    """从上传的 .xlsx 导入 TAPD 数据（追加式，不删除既有数据）

    2026-11-17 #143：权限收缩至超级管理员（原 require_editor）。
    """
    if 'multipart/form-data' not in (request.headers.get('content-type') or ''):
        raise HTTPException(400, '请以 multipart/form-data 方式上传 xlsx 文件')
    form = await request.form()
    up = form.get('file')
    if up is None:
        raise HTTPException(400, '未收到文件')
    raw = await up.read()
    if not raw:
        raise HTTPException(400, '文件为空')
    if not raw[:2] == b'PK':
        raise HTTPException(400, '不是有效的 xlsx 文件（请用 .xlsx 格式，不要用 .xls）')

    from openpyxl import load_workbook
    import io as _io
    try:
        wb = load_workbook(_io.BytesIO(raw), read_only=True, data_only=True)
    except Exception as ex:
        raise HTTPException(400, 'xlsx 解析失败：%s' % ex)

    # 优先读「导入数据」工作表，否则读第一个工作表
    ws = wb['导入数据'] if '导入数据' in wb.sheetnames else wb[wb.sheetnames[0]]
    rows = ws.iter_rows(values_only=True)
    try:
        header = next(rows)
    except StopIteration:
        raise HTTPException(400, 'xlsx 里没有数据行')
    # 表头归一：兼容中文表头与英文表头；自动去掉「*」「必填」等标注
    hmap = {}
    for i, h in enumerate(header):
        if h is None:
            continue
        key = norm_xlsx_header(h)
        if key:
            hmap[key] = i
    missing = [c for c in XLSX_REQUIRED if c not in hmap]
    if missing:
        raise HTTPException(400, '缺少必填列：%s'
                            % '、'.join(XLSX_COL_LABELS.get(c, c) for c in missing))

    conn = get_conn()
    created = updated = skipped = 0
    new_boards = {}
    try:
        for r in rows:
            if r is None or all(c is None or str(c).strip() == '' for c in r):
                continue
            def cell(name):
                i = hmap.get(name)
                if i is None or i >= len(r):
                    return ''
                v = r[i]
                if v is None:
                    return ''
                # 日期型单元格转成字符串，避免 2026-01-04 变成时间戳
                if hasattr(v, 'strftime'):
                    v = v.strftime('%Y-%m-%d %H:%M:%S')
                return str(v).strip()
            # ID 归一：从 Excel 导出的 ID 常带前后单引号（如 '116206979...），
            # 不去掉会导致与库中已有记录匹配不上、导入出重复数据
            def norm_id(v):
                return str(v).strip().strip("'").strip('"').strip()
            card_name = cell('card_name')
            board_name = cell('board_name')
            if not card_name or not board_name:
                skipped += 1
                continue
            # 示例行：以「示例」开头的事项名视为模板占位，不导入真实库
            if card_name.startswith('示例') or board_name.startswith('示例'):
                skipped += 1
                continue
            # ── 看板匹配改为**按名称**（2026-11-06 #86：文件内 ID 类列一律忽略）──
            # ① 同一 xlsx 内同名的看板共用一个 board_id；
            # ② 库中已有同名看板 → 直接向其追加事项（不新建、不覆盖配置）；
            # ③ 都没有 → 生成新 board_id 并登记（不写 board_config，归属部门稍后在「看板管理」指定）
            if board_name in new_boards:
                board_id = new_boards[board_name]
            else:
                existing = dbq('SELECT board_id FROM boards WHERE board_name=? LIMIT 1', (board_name,))
                if existing:
                    board_id = existing[0]['board_id']
                else:
                    board_id = 'B' + str(int(time.time() * 1000000)) + str(len(new_boards))
                    dbe('INSERT OR IGNORE INTO boards (board_id, board_name, owner, sort, created_at) '
                        'VALUES (?,?,?,?,?)',
                        (board_id, board_name, cell('board_creator') or username, 0,
                         time.strftime('%Y-%m-%d %H:%M:%S')))
                new_boards[board_name] = board_id
            # ── 事项编号一律系统生成（#86：仅新增，文件内的 card_id 列被忽略）──
            card_id = 'C' + str(int(time.time() * 1000000)) + str(created)
            status = cell('status').lower()
            status = XLSX_STATUS_MAP.get(status, status) or 'open'
            status_name = cell('status_name') or {'done': '已完成', 'progressing': '进行中', 'notstarted': '未开始', 'open': '未完成'}.get(status, '未完成')
            vals = {
                'card_id': card_id, 'board_id': board_id, 'board_name': board_name,
                'column_id': '', 'column_name': cell('column_name'),
                'workspace_id': '', 'card_name': card_name,
                'status': status, 'status_name': status_name,
                'priority': cell('priority'), 'creator': cell('creator') or username,
                'owner': _p_accs(cell('owner')), 'cc': _p_accs(cell('cc')), 'follower': cell('follower'),   # T-267i430: 导入也存账号
                'begin': cell('begin'), 'due': cell('due'), 'completed': cell('completed'),
                'created': cell('created') or time.strftime('%Y-%m-%d %H:%M:%S'),
                'modified': cell('modified') or time.strftime('%Y-%m-%d %H:%M:%S'),
                'description': cell('description'), 'attachment_count': '0',
                'label': cell('label'), 'b_sort': cell('b_sort') or '0',
                'entity_type': cell('entity_type') or 'BoardCard',
                'cover_setted': cell('cover_setted') or '0', 'cover_info': '',
                'is_filed': cell('is_filed') or '0', 'created_from': '',
                'date_status': '', 'due_time_ux': cell('due'), 'begin_date_status': '',
                'begin_time_ux': cell('begin'), 'comments': cell('comments') or '0',
                'column_sort': cell('column_sort') or '0',
                'board_status': cell('board_status') or 'open',
                'board_creator': cell('board_creator'), 'parent_id': '', 'version': '1', 'deleted': '0',
            }
            # 仅新增（#86）：card_id 一律新生成，永不可能命中已有记录 → 纯 INSERT，
            # 不再存在覆盖/更新路径；updated 恒为 0（保留返回字段兼容前端提示）
            cols = [k for k in CARD_FIELDS if k in vals]
            conn.execute(f'INSERT INTO cards ({",".join(cols)}) VALUES ({",".join("?"*len(cols))})',
                         [vals[k] for k in cols])
            # 板块不存在则按 board_id::板块名 自动登记（已存在的不动，不覆盖板块配置）
            if cell('column_name'):
                ensure_column(board_id, cell('column_name'), '', username)
            created += 1
        conn.commit()
    except HTTPException:
        conn.rollback()
        raise
    except Exception as ex:
        conn.rollback()
        raise HTTPException(500, '写入失败：%s' % ex)

    log_action('__import_xlsx__', username, 'import', f'created={created} updated={updated} skipped={skipped}')
    audit_log(username, client_ip(request), 'import_xlsx', 'xlsx 数据导入',
              f'仅新增导入：新增 {created} 条、跳过 {skipped} 条（不覆盖已有数据）', 'success')
    await ws_mgr.broadcast({'type': 'card_update', 'card_id': '*', 'by': username})
    return {'ok': True, 'created': created, 'updated': updated, 'skipped': skipped,
            'boards': len(new_boards)}


# ---------------- API：审计日志查询（仅管理员） ----------------
@app.get('/api/audit-logs')
def get_audit_logs(start: Optional[str] = None, end: Optional[str] = None,
                   action: Optional[str] = None, username: Optional[str] = None,
                   ip: Optional[str] = None, result: Optional[str] = None,
                   page: int = 1, page_size: int = 30,
                   current_user: str = Depends(require_admin), request: Request = None):
    where, vals = [], []
    if start:
        where.append('ts >= ?'); vals.append(start if len(start) > 10 else start + ' 00:00:00')
    if end:
        where.append('ts <= ?'); vals.append(end if len(end) > 10 else end + ' 23:59:59')
    if action:
        where.append('action = ?'); vals.append(action)
    if username:
        where.append('username LIKE ?'); vals.append(f'%{username}%')
    if ip:
        where.append('ip LIKE ?'); vals.append(f'%{ip}%')
    if result:
        where.append('result = ?'); vals.append(result)
    cond = ('WHERE ' + ' AND '.join(where)) if where else ''
    total = dbq(f'SELECT COUNT(*) n FROM audit_logs {cond}', vals)[0]['n']
    page = max(1, page)
    page_size = max(1, min(page_size, 200))
    offset = (page - 1) * page_size
    rows = dbq(f'SELECT id, ts, username, ip, action, target, detail, result '
               f'FROM audit_logs {cond} ORDER BY id DESC LIMIT ? OFFSET ?',
               vals + [page_size, offset])
    return {'total': total, 'page': page, 'page_size': page_size,
            'items': [dict(r) for r in rows]}

# ---------------- 静态页面 ----------------
import time as _time
def _index_resp():
    p = os.path.join(STATIC_DIR, 'index.html')
    with open(p, 'r', encoding='utf-8') as f:
        html = f.read()
    # 注入构建戳，确保浏览器每次都重新加载（开发期破缓存）
    html = html.replace('</head>', f'<meta name="build" content="{int(_time.time())}">\n</head>', 1)
    return Response(
        content=html, media_type='text/html',
        headers={'Cache-Control': 'no-store, max-age=0', 'Pragma': 'no-cache', 'Expires': '0'}
    )

def _login_resp():
    # 直读磁盘 + 注入构建戳（与 _index_resp 同款）：即使浏览器/中间层忽略
    # no-cache 头，页面内容也随每次响应更新，杜绝「改了 CSS 刷新不生效」（#147 反馈）
    p = os.path.join(STATIC_DIR, 'login.html')
    with open(p, 'r', encoding='utf-8') as f:
        html = f.read()
    html = html.replace('</head>', f'<meta name="build" content="{int(_time.time())}">\n</head>', 1)
    return Response(
        content=html, media_type='text/html',
        headers={'Cache-Control': 'no-cache, no-store, must-revalidate',
                 'Pragma': 'no-cache', 'Expires': '0'}
    )

@app.get('/')
def index():
    return _index_resp()

@app.get('/login')
def login_page():
    return _login_resp()

# 登录页小精灵挂件（T-013）：GET /pet/{no} → 按 NNNN 前缀匹配的宝可梦像素图。
# T-013f：素材随包部署 —— 主路径 src/static/pokemon_sprites/（sync.sh 整包推
# static/，服务器无需仓库根目录）；仓库根 pokemon_sprites/ 保留为本地兼容回退。
# 只读、按编号白名单前缀匹配，不做通用目录挂载（避免路径穿越暴露任意文件）。
# 版权素材仅限内部使用。
_PET_DIRS = [
    os.path.join(STATIC_DIR, 'pokemon_sprites'),
    os.path.join(BASE_DIR, '..', '..', 'pokemon_sprites'),
]

@app.get('/pet/{no:int}')
def pet_sprite(no: int):
    if not 1 <= no <= 386:
        raise HTTPException(404, '精灵编号超出范围')
    import glob as _glob
    for d in _PET_DIRS:
        hits = _glob.glob(os.path.join(d, '%04d_*.png' % no))
        if hits:
            return FileResponse(hits[0],
                                headers={'Cache-Control': 'public, max-age=86400'})
    raise HTTPException(404, '精灵图不存在')


# 上传的小精灵图片（T-0177）：GET /pet/up/{id} → pet_images.data（data URL）解码直出。
# 公开无鉴权 —— 登录页在登录前就要展示；id 由 AUTOINCREMENT 单调分配永不复用，
# 故可放心长缓存。仅按 id 白名单读取，不暴露目录结构。
@app.get('/pet/up/{iid:int}')
def pet_uploaded_sprite(iid: int):
    row = dbq('SELECT data FROM pet_images WHERE id=?', (iid,))
    if not row:
        raise HTTPException(404, '小精灵图片不存在')
    data_url = row[0]['data']
    try:
        head, _, payload = data_url.partition(',')
        mime = head[5:].split(';')[0].strip().lower() or 'image/png'
        raw = base64.b64decode(payload)
    except Exception:
        raise HTTPException(500, '图片数据损坏')
    headers = {'Cache-Control': 'public, max-age=86400',
               'X-Content-Type-Options': 'nosniff'}
    if mime == 'image/svg+xml':
        # SVG 直出沙箱（T-0181）：入库前已净化，双保险封死脚本执行面
        headers['Content-Security-Policy'] = "sandbox; default-src 'none'; style-src 'unsafe-inline'"
    return Response(content=raw, media_type=mime, headers=headers)

# 默认占位图（用户未上传头像/个人照片时统一展示）。
# 用白名单而非通用静态目录挂载 —— 避免路径穿越把任意文件暴露出去。
_STATIC_FILES = {
    '/static/default-photo.jpg': 'default-photo.jpg',
    '/static/pelican-bike.html': 'pelican-bike.html',   # 登录页左侧动画（iframe 嵌入）
}

@app.get('/static/{filename}')
def static_asset(filename: str):
    real = _STATIC_FILES.get('/static/' + filename)
    if not real:
        raise HTTPException(404, '资源不存在')
    path = os.path.join(STATIC_DIR, real)
    if not os.path.isfile(path):
        raise HTTPException(404, '资源不存在')
    return FileResponse(path, headers={'Cache-Control': 'public, max-age=86400'})

# ==================== 周报集成（T-250） ====================
# 独立体系，与事项工作台零耦合：组员按周拉取板块事项生成**快照副本**，
# 不回写 cards / card_week_progress / board_columns。
# 上推链：组员→组长→部门文书→部门长→中心文书→总经理→中心负责人。

# T-267i92：审核链 5 级 —— 组员→组长→部门文书→部门长→中心文书（**中心文书=链末最后处理人**）。
#   原 7 级（含 gm 总经理 / center_head 中心负责人）按用户口径移出周报链。
#   存量数据仅到 level 2，无 level≥5 存量 → 无需迁移。
#   后续【发布 / 整合 / 归档】是三个**独立能力**（不同于此审核流程），仅中心文书有编辑权力。
_WEEKLY_LEVELS = [(1, 'member', '组员'), (2, 'group_leader', '组长'), (3, 'dept_clerk', '部门文书'),
                  (4, 'dept_head', '部门长'), (5, 'center_clerk', '中心文书')]
_WEEKLY_CHAIN_LAST = 'center_clerk'   # T-267i92：链末（最后处理人）
_WEEKLY_CHAIN_LAST_LV = 5
_WEEKLY_LVL = {rk: lv for lv, rk, _nm in _WEEKLY_LEVELS}
_WEEKLY_ROLE_NAME = {rk: nm for _lv, rk, nm in _WEEKLY_LEVELS}
_WEEK_OK_RE = re.compile(r'^\d{4}年第\d{1,2}周$')


class WeeklySaveReq(BaseModel):
    week: str = ''
    content: List[dict] = []
    extras: str = ''
    report_id: int = 0            # T-263：定向草稿（从周报历史回填编辑时带上；0=新建草稿/正式件直提）
    only_unsubmitted: int = 0     # T-267i248-bis：仅提交**未提交小组**的分片（前端二次确认后置 1）


class WeeklyRowDeleteReq(BaseModel):
    report_id: int


class WeeklySubmitReq(BaseModel):
    week: str = ''
    content: List[dict] = []
    extras: str = ''


class WeeklyReviewReq(BaseModel):
    week: str = ''
    target: str
    action: str            # approve / reject
    comment: str = ''
    role: str = ''         # T-267i3：审核人视角角色锚（多角色切换后审核边随当前角色算）
    level: int = 0         # T-267i41：被审核行层级（多角色者本人即下级时，精确定位其对应层级行）
    node: int = 0          # T-267i210：被审核人节点（专项小组行独立定位）


class WeeklyRemindReq(BaseModel):
    week: str = ''
    role: str = ''         # T-267i3：催促人视角角色锚（链下级随当前角色算，与下级状态卡口径一致）
    targets: List[str] = []


class WeeklyHistDeleteReq(BaseModel):
    report_id: int


def _wk_now():
    return datetime.now().strftime('%Y-%m-%d %H:%M')


def _wk_default_week():
    return week_label(_date.today().isoformat())


def _wk_norm_week(week):
    week = (week or '').strip()
    if not _WEEK_OK_RE.match(week):
        raise HTTPException(400, '周数格式应为「2026年第48周」')
    return week


def _wk_member_name(username):
    r = dbq('SELECT name FROM team_members WHERE account=?', (username,))
    return ((r[0]['name'] if r else '') or username)


def _weekly_owned_columns(username, nm: str = ''):
    """本人作为**有效板块负责人**的板块列表（T-267i154，2026-12-04 用户口径）。

    「有效」= ① board_columns.owner 含本人（账号/姓名双口径）
             ② 看板未封存
             ③ 板块负责人与看板负责人同一小组（_column_owner_group_error 无冲突）。
    /api/weekly/pull（拉取范围）与 /api/weekly/link_cards（手工链接候选）共用本函数
    —— 读取口径与板块负责人写入校验规则同源，避免各写一套口径漂移。
    """
    nm = nm or _wk_member_name(username)
    me = {username, nm} - {''}
    cache, out = {}, []
    for c in dbq('''SELECT bc.board_id AS board_id, bc.column_id AS column_id,
                           bc.column_name AS column_name, bc.owner AS col_owner,
                           bc.category AS category, b.board_name AS board_name,
                           b.archived AS archived
                    FROM board_columns bc JOIN boards b ON b.board_id=bc.board_id'''):
        owners = {x.strip() for x in
                  (c['col_owner'] or '').replace('；', ';').replace(',', ';').split(';') if x.strip()}
        if not (owners & me) or c['archived']:
            continue
        if _column_owner_reject_error(c['board_id'], c['col_owner'], cache):
            continue                       # 跨组配置 → 不算有效板块负责人
        out.append(c)
    return out


def _wk_board_group_node(board_id, username=''):
    """看板 → 绑定的**小组节点**（workgroups.boards → org_nodes.wg_id）。

    T-267i227：组员周报按事项所属看板分流审核 —— 看板绑定在哪个小组，就由该组组长审。
    多个组绑同一看板时，优先「本人所在的组」；都不在则取第一个；无绑定返回 0。
    """
    if not board_id:
        return 0
    # T-267i382：**唯一绑定表**优先（同一时点一条生效记录，不按人分支）
    _b = dbq('SELECT node_id FROM board_group_bind WHERE board_id=? AND end_at IS NULL', (board_id,))
    if _b:
        return int(_b[0]['node_id'] or 0)
    wg = [r['id'] for r in dbq("SELECT id, boards FROM workgroups WHERE IFNULL(boards,'')<>''")
          if board_id in [x.strip() for x in (r['boards'] or '').split(',') if x.strip()]]
    if not wg:
        return 0
    marks = ','.join('?' * len(wg))
    nodes = [dict(r) for r in dbq(
        f"""SELECT id, name FROM org_nodes WHERE wg_id IN ({marks})
              AND node_type IN ('group','special') AND IFNULL(deleted,0)=0 ORDER BY id""",
        tuple(wg))]
    if not nodes:
        return 0
    # 优先级：① 看板负责人是该组组长（T-267i213 集成锚定看板负责人，同一口径）
    #          ② 本人是该组**组员**（跨组兼职时按组员身份送审）
    #          ③ 第一个绑定组
    _b = dbq('SELECT owner FROM boards WHERE board_id=?', (board_id,))
    owner = ((_b[0]['owner'] if _b else '') or '').strip()
    if owner:
        for n in nodes:
            e = _wk_reviewer_edge('member', int(n['id']))
            if e and e['account'] == owner:
                return int(n['id'])
    if username:
        mine = {int(r['node_id']) for r in dbq(
            """SELECT a.node_id AS node_id FROM org_appointments a
               JOIN team_members m ON m.id=a.member_id
               WHERE m.account=? AND a.role_key='member'""", (username,))}
        for n in nodes:
            if int(n['id']) in mine:
                return int(n['id'])
    return int(nodes[0]['id'])


def _snap_lock_card(card_id, by='system', kind='done'):
    """事项**完成/关闭** → 固化 小组/负责人/参与人（T-267i382 / T-267i394：关闭等同结存）。"""
    r = dbq('SELECT board_id, column_id, owner, cc, node_id, snap_json FROM cards WHERE card_id=?', (card_id,))
    if not r:
        return
    c = r[0]
    if c['snap_json']:
        return                                   # 已锁定，不重复写（保留首次锁定的值）
    nid = _wk_row_group_node(c['board_id'], c['column_id'], card_id, '')
    snap = {'node_id': int(nid or 0), 'node_name': _wk_node_name(int(nid or 0)) if nid else '',
            'owner': c['owner'] or '', 'cc': c['cc'] or '',
            'kind': kind,
            'locked_at': time.strftime('%Y-%m-%d %H:%M:%S'), 'by': by}
    dbe('UPDATE cards SET snap_json=? WHERE card_id=?', (json.dumps(snap, ensure_ascii=False), card_id))


def _snap_unlock_card(card_id, by='system', kind=None):
    """撤销完成 / 开启 → 解除快照（另一终态仍在则保留）。"""
    if kind == 'closed':
        r = dbq('SELECT status FROM cards WHERE card_id=?', (card_id,))
        if r and (r[0]['status'] or '') == 'done':
            return
    if kind == 'done':
        r = dbq('SELECT closed FROM cards WHERE card_id=?', (card_id,))
        if r and (r[0]['closed'] or 0):
            return
    dbe("UPDATE cards SET snap_json='' WHERE card_id=?", (card_id,))
    audit_log(by, '', 'update', f'卡片 {card_id}', '撤销完成，解除基本信息锁定', 'success')


def _snap_lock_column(board_id, column_id, by='system', kind='done'):
    """板块完成 / **结存** → 固化 小组/负责人/参与人（T-267i390：结存与完成同等终态）。"""
    r = dbq('SELECT owner, participants, node_id, snap_json FROM board_columns WHERE board_id=? AND column_id=?',
            (board_id, column_id))
    if not r or r[0]['snap_json']:
        return
    c = r[0]
    nid = _wk_row_group_node(board_id, column_id, '', '')
    snap = {'node_id': int(nid or 0), 'node_name': _wk_node_name(int(nid or 0)) if nid else '',
            'owner': c['owner'] or '', 'cc': c['participants'] or '',
            'kind': kind,
            'locked_at': time.strftime('%Y-%m-%d %H:%M:%S'), 'by': by}
    dbe('UPDATE board_columns SET snap_json=? WHERE board_id=? AND column_id=?',
        (json.dumps(snap, ensure_ascii=False), board_id, column_id))


def _snap_unlock_column(board_id, column_id, by='system', kind=None):
    """解除板块快照。`kind='sealed'` 时若板块仍为**已完成**则保留快照（另一终态仍在）。"""
    if kind == 'sealed':
        r = dbq('SELECT completion FROM board_columns WHERE board_id=? AND column_id=?', (board_id, column_id))
        if r and (r[0]['completion'] or '') == 'done':
            return
    if kind == 'done':
        r = dbq('SELECT sealed FROM board_columns WHERE board_id=? AND column_id=?', (board_id, column_id))
        if r and (r[0]['sealed'] or 0):
            return
    dbe("UPDATE board_columns SET snap_json='' WHERE board_id=? AND column_id=?", (board_id, column_id))
    audit_log(by, '', 'update', f'板块 {board_id}/{column_id}', '撤销完成，解除基本信息锁定', 'success')


def _wk_card_group_node(card_id, username=''):
    """T-267i381（用户 2026-12-11）：**事项级**小组绑定（cards.node_id）。"""
    if not card_id:
        return 0
    r = dbq('SELECT node_id FROM cards WHERE card_id=?', (card_id,))
    return int(r[0]['node_id'] or 0) if r else 0


def _wk_column_group_node(board_id, column_id, username=''):
    """**板块级**小组绑定（board_columns.node_id）。"""
    if not board_id or not column_id:
        return 0
    r = dbq('SELECT node_id FROM board_columns WHERE board_id=? AND column_id=?', (board_id, column_id))
    return int(r[0]['node_id'] or 0) if r else 0


def _wk_row_group_node(board_id, column_id, card_id, username=''):
    """小组解析（T-267i382 定稿）：
      ① **已锁定快照**（事项完成 / 板块完成）→ 用历史值，组织调整不再影响；
      ② 事项级 `cards.node_id`；
      ③ 板块级 `board_columns.node_id`；
      ④ 看板级 `board_group_bind`（唯一绑定表）→ 兼容期回退 workgroups.boards。
    """
    if card_id:
        _sn = dbq('SELECT snap_json FROM cards WHERE card_id=?', (card_id,))
        if _sn and _sn[0]['snap_json']:
            try:
                _n = int((json.loads(_sn[0]['snap_json']) or {}).get('node_id') or 0)
                if _n:
                    return _n
            except Exception:
                pass
    if board_id and column_id:
        _cs = dbq('SELECT snap_json FROM board_columns WHERE board_id=? AND column_id=?', (board_id, column_id))
        if _cs and _cs[0]['snap_json']:
            try:
                _n = int((json.loads(_cs[0]['snap_json']) or {}).get('node_id') or 0)
                if _n:
                    return _n
            except Exception:
                pass
    nid = _wk_card_group_node(card_id, username)
    if nid:
        return nid
    nid = _wk_column_group_node(board_id, column_id, username)
    if nid:
        return nid
    return _wk_board_group_node(board_id, username)


def _wk_row_target_node(row, username, fallback):
    """一行周报内容应归属的小组节点：事项 → 看板 → 绑定小组；无则回退提交节点。"""
    cards = [x.strip() for x in str(row.get('src_card') or row.get('card_id') or '').split(';') if x.strip()]
    if not cards:
        return int(fallback or 0)
    cr = dbq('SELECT board_id, column_id FROM cards WHERE card_id=?', (cards[0],))
    if not cr:
        return int(fallback or 0)
    return _wk_row_group_node(cr[0]['board_id'], cr[0]['column_id'], cards[0], username) or int(fallback or 0)


def _wk_scope_node_ids(raw_ids):
    """T-267i433：打回锁定节点 → 归属节点集合。
    小组/专项 = 自身；部门/中心 = 自身 + 全部后代（周报行归属落在小组节点上）。"""
    out = set()
    for x in raw_ids or []:
        try:
            nid = int(x)
        except Exception:
            continue
        if not nid:
            continue
        r = dbq('SELECT node_type FROM org_nodes WHERE id=?', (nid,))
        t = ((r[0]['node_type'] if r else '') or '').strip()
        out.add(nid)
        if t not in ('group', 'special'):
            out |= {int(d) for d in _org_node_descendants(nid)}
    return out


_WK_ROLE_CN = {'member': '组员', 'group_leader': '组长', 'dept_clerk': '部门文书',
               'dept_head': '部门长', 'center_clerk': '中心文书', 'center_head': '中心负责人',
               'center_backbone': '中心骨干', 'gm': '总经理'}


def _wk_role_cn(account):
    """账号 → 岗位中文名（不在小组架构内的：中心骨干 / 总经理 / 部门长 等，T-267i379）"""
    if not account:
        return ''
    r = dbq('''SELECT a.role_key FROM org_appointments a JOIN team_members m ON m.id=a.member_id
               WHERE m.account=? ORDER BY a.id DESC LIMIT 1''', (account,))
    if r and r[0]['role_key']:
        return _WK_ROLE_CN.get(r[0]['role_key'], '')
    return ''


# ── 来源链（T-267i402 用户 2026-12-14）──────────────────────────────────────
# 来源改为**链式结构**：每个提交节点都保留，顺序与前后关系（prev）不覆盖、不合并；
# 每次提交只在链尾追加当前提交人。存 `weekly_report_items.src_chain`（JSON 数组）。
_WK_NM_GRP = re.compile(r'\s*[（(]([^（）()]{1,20})[）)]\s*$')
_WK_CH_SEP = re.compile(r'\s*(?:›|→)\s*')


def _wk_chain_split_name(raw):
    """姓名清洗：`柯培琳（内控组）（管理部）` → 姓名「柯培琳」+ 组名「内控组」（取最内层括号）。

    T-267i416（用户 2026-12-14「怎么会有 5 个链接、4 个来源」「（内控组）（管理部）」）：
    历史脏数据里 `src_name` 曾把**整段链文本**当姓名写进去（形如 `A（组） › B（组）`），
    后端起链时被拆成单个节点 → 节点 name 里带「›」和重复括号。读链时在这里统一拆干净。
    """
    core = str(raw or '').strip()
    if not core:
        return None, ''
    grp = ''
    while True:
        m = _WK_NM_GRP.search(core)
        if not m:
            break
        if not grp:
            grp = m.group(1).strip()
        core = core[:m.start()].strip()
    return (core or None), grp


def _wk_chain_clean(arr):
    """链节点清洗：拆开「链文本当姓名」的脏节点、去掉名字里重复的组名括号、重排 prev。"""
    out = []
    for n in (arr or []):
        if not isinstance(n, dict):
            continue
        for part in [x for x in _WK_CH_SEP.split(str(n.get('name') or '').strip()) if x.strip()]:
            nm, g_inner = _wk_chain_split_name(part)
            if not nm:
                continue
            it_nm = nm
            out.append({'name': it_nm, 'account': (n.get('account') or ''), 'role': n.get('role') or '',
                        'at': n.get('at') or '', 'group': g_inner or (n.get('group') or ''),
                        'prev': len(out) - 1})
    return out


_WK_NM2ACC = {}          # 姓名 → 账号 小缓存（T-267i429：避免每次读链都查库；上限 500）


def _wk_chain_fill_acc(arr):
    """T-267i429（用户 2026-12-15「贺凡成〔未识别〕是什么意思」）：
    历史节点**只有姓名没有 account** → 读的时候先按「姓名 → 账号」解析补上 account（真正的成员不该被标未识别）；
    只有**架构里查不到账号**的节点才标 `legacy`（前端显示〔未识别〕），提交时丢弃并重建。
    注意：这是「把缺 id 的历史节点按 id 补全」，不是用名字当身份去匹配业务对象。"""
    for n in arr or []:
        if (n.get('account') or '').strip():
            n.pop('legacy', None)
            continue
        nm = str(n.get('name') or '').strip()
        acc = ''
        if nm:
            if nm in _WK_NM2ACC:
                acc = _WK_NM2ACC[nm]
            else:
                acc = _wk_acc_of_name(nm)
                if acc and len(_WK_NM2ACC) < 500:      # 只缓存**命中**（不缓存未命中，免得新建成员后被旧空值挡住）
                    _WK_NM2ACC[nm] = acc
        if acc:
            n['account'] = acc
            n.pop('legacy', None)
        else:
            n['legacy'] = 1
    return arr


def _wk_chain_load(s):
    if isinstance(s, list):
        return _wk_chain_fill_acc(_wk_chain_clean(s))
    try:
        arr = json.loads(s or '[]')
    except Exception:
        arr = []
    return _wk_chain_fill_acc(_wk_chain_clean(arr)) if isinstance(arr, list) else []


def _wk_chain_ensure_owner(chain, src_card, group=''):
    """T-267i437（用户 2026-12-17 17:32「直接集成，来源链条也没了」）：
    集成/拉取带入的链若缺「事项负责人」，把负责人补到链尾（已在链里不重复）。
    例：施志娴报的事项（负责人=贺凡成）→ 链 = 施志娴 › 贺凡成，不再只有施志娴一人。"""
    out = [dict(n) for n in (chain or [])]
    cids = [x.strip() for x in str(src_card or '').replace('；', ';').split(';') if x.strip()]
    if not cids:
        return out
    cr = dbq('SELECT owner FROM cards WHERE card_id=?', (cids[0],))
    if not cr:
        return out
    a2n = _account_name_map()
    have = {str(n.get('name') or '') for n in out}
    for tok in _people_split(cr[0]['owner'] or ''):
        nm = a2n.get(tok, tok)
        if not nm or nm in have:
            continue
        out.append({'name': nm, 'account': (tok if tok in a2n else ''), 'role': '', 'at': '',
                    'group': group or '', 'prev': len(out) - 1})
        have.add(nm)
    for k, n in enumerate(out):
        n['prev'] = k - 1
    return out


# T-267i440（用户 2026-12-18 15:16「你应该抓完整责任链条，然后根据角色节点砍去尚未达到的环节」）：
#   来源链 = **完整责任链**按当前角色节点裁剪后的前缀，不再按某份报告碰巧存了什么来拼：
#     完整责任链：板块负责人 → 事项负责人 → 组长 → 部门文书 → 部门长 → 中心文书 → 中心负责人（按事项所属
#     小组节点及其上级部门/中心节点上的任命，依次排列）
#     裁剪：定位「当前用户 × 当前岗位 × 当前节点」在链上的位置，保留其**之前**的环节（尚未达到的本级及以后砍掉）；
#     找不到当前岗位（如管理员/跨组）时按岗位层级保留低于当前层级的环节（负责人始终保留）。
_WK_ORG_CHAIN_ROLES = ('group_leader', 'dept_clerk', 'dept_head', 'center_clerk', 'center_head')


def _wk_full_chain_stages(card_id):
    """完整责任链（不裁剪）：[{account,name,role,node_id,group}...]。"""
    if not card_id:
        return []
    cr = dbq('SELECT board_id, column_id, owner FROM cards WHERE card_id=?', (card_id,))
    if not cr:
        return []
    bid = cr[0]['board_id'] or ''
    cid = cr[0]['column_id'] or ''
    col = dbq('SELECT owner FROM board_columns WHERE board_id=? AND column_id=?', (bid, cid))
    col_owner = (col[0]['owner'] if col else '') or ''
    gnode = int(_wk_row_group_node(bid, cid, card_id, '') or _wk_board_group_node(bid) or 0)
    gname = _wk_node_name(gnode) if gnode else ''
    a2n = _account_name_map()
    n2a = _name_to_account_uniq()
    stages = []

    def _add(raw, role, node_id=0, grp=''):
        for tok in _people_split(raw or ''):
            acc = tok if tok in a2n else n2a.get(tok, '')
            nm = a2n.get(tok, a2n.get(acc, tok))
            if not (nm or acc):
                continue
            stages.append({'account': acc, 'name': nm, 'role': role,
                           'node_id': int(node_id or 0), 'group': grp or gname})

    _add(col_owner, 'column_owner', gnode, gname)      # ① 板块负责人
    _add(cr[0]['owner'] or '', 'owner', gnode, gname)  # ② 事项负责人
    if gnode:
        ancs = _wk_ancestor_chain(gnode)
        grp_ids = [n for n in ancs if _wk_node_type(n) in ('group', 'special')]
        dept_ids = [n for n in ancs if _wk_node_type(n) == 'dept']
        ctr_ids = [n for n in ancs if _wk_node_type(n) == 'center']
        for rk, ids in (('group_leader', grp_ids), ('dept_clerk', dept_ids), ('dept_head', dept_ids),
                        ('center_clerk', ctr_ids), ('center_head', ctr_ids)):
            for nid in ids:
                gn = _wk_node_name(nid)
                for r in dbq('''SELECT m.account AS account, m.name AS name
                                FROM org_appointments a JOIN team_members m ON m.id=a.member_id
                                WHERE a.node_id=? AND a.role_key=? ORDER BY a.id''', (nid, rk)):
                    if r['account']:
                        stages.append({'account': r['account'], 'name': r['name'] or r['account'],
                                       'role': rk, 'node_id': int(nid), 'group': gn})
        # 总经理（如有任命，链尾）
        for r in dbq('''SELECT m.account AS account, m.name AS name FROM org_appointments a
                        JOIN team_members m ON m.id=a.member_id WHERE a.role_key='gm' ORDER BY a.id'''):
            if r['account']:
                stages.append({'account': r['account'], 'name': r['name'] or r['account'],
                               'role': 'gm', 'node_id': 0, 'group': gname})
    return stages


def _wk_chain_for_ctx(card_id, username='', ctx=None, _cache=None):
    """完整责任链按当前角色节点裁剪 → 来源链节点数组；无完整链信息返回 None（调用方走兜底）。"""
    if _cache is not None and card_id in _cache:
        stages = _cache[card_id]
    else:
        stages = _wk_full_chain_stages(card_id)
        if _cache is not None:
            _cache[card_id] = stages
    if not stages:
        return None
    ctx = ctx or {}
    uname = (username or ctx.get('username') or '').strip()
    rk = (ctx.get('role_key') or '').strip()
    lv = int(ctx.get('level') or 0)
    nid = int(ctx.get('node_id') or 0)
    cut = None
    if uname:
        mynm = _wk_member_name(uname)
        # 精确：同账号 × 同岗位 × 同节点
        for i, st in enumerate(stages):
            if st['account'] == uname and st['role'] == rk and (not nid or st['node_id'] == nid):
                cut = i
                break
        if cut is None:   # 同账号 × 同岗位
            for i, st in enumerate(stages):
                if st['account'] == uname and st['role'] == rk:
                    cut = i
                    break
        if cut is None:   # 旧数据账号为空 → 按姓名 × 岗位
            for i, st in enumerate(stages):
                if st['name'] == mynm and st['role'] == rk:
                    cut = i
                    break
    if cut is not None:
        kept = stages[:cut]
    elif lv:
        def _lvl(st):
            if st['role'] in ('column_owner', 'owner'):
                return 0
            return _WK_ROLE_LEVEL.get(st['role'], 99)
        kept = [st for st in stages if _lvl(st) < lv]
    else:
        kept = stages
    out, seen = [], set()
    for st in kept:
        key = st['account'] or st['name']
        if not key or key in seen:
            continue
        seen.add(key)
        out.append({'name': st['name'], 'account': st['account'], 'role': st['role'],
                    'at': '', 'group': st['group'], 'prev': len(out) - 1})
    return out


def _wk_apply_ctx_chains(items, username, ctx):
    """T-267i440：编辑/回填视图的每一行来源链统一按「完整责任链 → 当前角色节点裁剪」重算
    （历史库里存的短链/旧链不再直接展示）。"""
    if not items or not ctx:
        return items
    cache = {}
    for it in items or []:
        cid = next((x.strip() for x in str(it.get('src_card') or '').replace('；', ';').split(';') if x.strip()), '')
        if not cid:
            continue
        ch = _wk_chain_for_ctx(cid, username, ctx, cache)
        if not ch:
            continue
        try:
            gn = _wk_chain_group_of_item(cid) or ''
        except Exception:
            gn = ''
        for n in ch:
            n['group'] = gn or n.get('group') or ''
        it['src_chain'] = ch
    return items


def _wk_chain_dump(arr):
    return json.dumps(arr or [], ensure_ascii=False)


def _wk_chain_text(arr):
    """展示用：`计涛涛 › 施志娴 › 柯培琳`。"""
    return ' › '.join([str((n or {}).get('name') or '').strip()
                       for n in (arr or []) if (n or {}).get('name')])


def _wk_chain_group_of_item(src_card):
    """**事项归属的小组**（事项 → 板块 → 看板 三级解析，最细优先）——来源节点括号里的组名。"""
    cid = next((x.strip() for x in str(src_card or '').replace('；', ';').split(';') if x.strip()), '')
    if not cid:
        return ''
    cr = dbq('SELECT board_id, column_id FROM cards WHERE card_id=?', (cid,))
    if not cr:
        return ''
    nid = _wk_row_group_node(cr[0]['board_id'], cr[0]['column_id'], cid, '')
    return _wk_node_name(nid) if nid else ''


def _wk_acc_of_name(nm):
    """姓名 → 账号（team_members 精确名匹配，唯一命中才认；用于把**人名**换成 id 口径的 account）"""
    nm = str(nm or '').strip()
    if not nm:
        return ''
    r = dbq('SELECT account FROM team_members WHERE name=? LIMIT 2', (nm,))
    if len(r) == 1 and (r[0]['account'] or '').strip():
        return r[0]['account'].strip()
    if dbq('SELECT 1 FROM team_members WHERE account=?', (nm,)):
        return nm                                   # 名字本身就是账号
    return ''


def _wk_label_by_id(src_card, names, fallback_group=''):
    """来源标签「组名-姓名」**只按 id 链算**：组名 ← node_id（card→板块→看板→架构），
    姓名 ← account（姓名→账号→team_members.name）。T-267i428。取不到 account 的名字不算 id 身份。"""
    names = [str(x or '').strip() for x in (names or []) if str(x or '').strip()]
    grp = fallback_group or _wk_chain_group_of_item(src_card) or ''
    if len(names) > 1:
        return ';'.join(names)
    acc = _wk_acc_of_name(names[0]) if names else ''
    nm = _wk_member_name(acc) if acc else ''
    if grp and nm:
        return '%s-%s' % (grp, nm)
    return nm or (names[0] if names else '')


def _wk_chain_from_names(names, group=''):
    """按**负责人/来源人**起链（无历史链时）：能解析到 account 的写 account，解析不到的标 legacy。

    T-267i428：链节点身份 = account（id 口径）；只有人名、查不到账号的 → 标 legacy（未识别）。"""
    out = []
    for nm in names or []:
        nm = str(nm or '').strip()
        if not nm:
            continue
        acc = _wk_acc_of_name(nm)
        node = {'name': ( _wk_member_name(acc) if acc else nm), 'account': acc, 'role': '', 'at': '',
                'group': group or '', 'prev': len(out) - 1}
        if not acc:
            node['legacy'] = 1
        out.append(node)
    return out


def _wk_chain_append(arr, username, role='', group=''):
    """链尾追加当前提交人（同一人连续提交不重复追加）。"""
    arr = _wk_chain_load(arr)
    nm = _wk_member_name(username)
    if arr and (arr[-1].get('account') == username or arr[-1].get('name') == nm):
        return arr
    arr = arr + [{'name': nm, 'account': username, 'role': role or '',
                  'at': _wk_now(), 'group': group or '', 'prev': len(arr) - 1}]
    return arr


def _wk_chain_append_report(rid, username, role=''):
    """提交时：给该报告的每一行追加来源节点（链尾）。

    T-267i422（用户 2026-12-14 18:09）：提交前先**清掉「后续/更高层级」的节点** ——
    历史脏链里下级继承了上级的链（如组长的行带着部门长），链条会跨节点显示；
    在提交这一刻按岗位层级过滤一次，脏节点随本次提交被洗掉。
    """
    _lv = _WK_ROLE_LEVEL.get((role or '').strip(), 0)
    _lvc = {}                                     # 账号→层级 缓存（同一提交里多次查库没必要）
    for it in dbq('SELECT seq, src_name, src_card, src_chain FROM weekly_report_items WHERE report_id=?', (rid,)):
        chain = _wk_chain_load(it['src_chain'])
        _grp = _wk_chain_group_of_item(it['src_card'])
        if not chain:
            chain = _wk_chain_from_names(
                [x for x in str(it['src_name'] or '').replace('；', ';').split(';') if x.strip()], _grp)
        if _lv:                                   # 只保留「本级及以下」的真实提交节点
            _keep = []
            for n in chain:
                _a = (n.get('account') or '').strip()
                if _a:
                    if _a not in _lvc:
                        _lvc[_a] = _wk_acc_level(_a)
                    if _lvc[_a] > _lv:
                        continue
                _keep.append(n)
            chain = _keep
        # T-267i428（用户 2026-12-15「清掉」）：**legacy 节点（无 account、无法按 id 识别）不保留** ——
        #   提交这一刻按 id 重建：用事项负责人（姓名→账号）重新起链，再接当前提交人。
        if any(not (n.get('account') or '').strip() for n in chain):
            chain = [n for n in chain if (n.get('account') or '').strip()]
        if not chain:
            _own = [x.strip() for x in str(it['src_name'] or '').replace('；', ';').split(';') if x.strip()]
            chain = [n for n in _wk_chain_from_names(_own, _grp) if n.get('account')]
        chain = _wk_chain_append(chain, username, role, _grp)
        tail = (chain[-1] or {}).get('name') if chain else (it['src_name'] or '')
        dbe('UPDATE weekly_report_items SET src_chain=?, src_name=? WHERE report_id=? AND seq=?',
            (_wk_chain_dump(chain), tail, rid, it['seq']))


# T-267i422：岗位 → 层级（用于判断链节点是否「在本级之后」）
_WK_ROLE_LEVEL = {'member': 1, 'group_leader': 2, 'dept_clerk': 3, 'dept_head': 4,
                  'center_clerk': 5, 'center_backbone': 5, 'center_head': 6, 'gm': 7}


def _wk_acc_level(acc):
    """账号 → 岗位层级（无任命返回 0，视为未知、不参与过滤）"""
    if not acc:
        return 0
    r = dbq('''SELECT a.role_key FROM org_appointments a JOIN team_members m ON m.id=a.member_id
               WHERE m.account=? ORDER BY a.id DESC LIMIT 1''', (acc,))
    return _WK_ROLE_LEVEL.get(((r[0]['role_key'] if r else '') or '').strip(), 0)


def _wk_chain_of_card(card_id, owner_names, group='', level=0, node_id=0):
    """拉取/集成：该事项**已有的来源链**优先，否则以事项负责人起链。

    T-267i422（用户 2026-12-14 18:09「这个链条是怎么到 jtt 的」「来源链条必须根据节点逐个显示，
    不能在下级时跨节点显示以后的节点」）：
    原实现取「最近一份带链的报告」**不限层级** —— 部门长/文书保存后，下级再拉同一事项就会把
    上级（后续节点）继承进来，链条跨节点显示。改为：**只从 level < 当前层级**的报告继承，
    「同节点」优先，「层级最接近」优先。
    """
    if card_id:
        sql = ("SELECT i.src_chain, r.username AS username, r.role_key AS role_key, r.node_id AS node_id "
               "FROM weekly_report_items i "
               "JOIN weekly_reports r ON r.id = i.report_id "
               "WHERE instr(i.src_card, ?)>0 AND IFNULL(i.src_chain,'')<>''")
        args = [card_id]
        if level:
            sql += ' AND r.level < ?'
            args.append(int(level))
        sql += (' ORDER BY (CASE WHEN r.node_id = ? THEN 0 ELSE 1 END),'
                ' r.level DESC, i.report_id DESC, i.seq DESC LIMIT 1')
        args.append(int(node_id or 0))
        row = dbq(sql, tuple(args))
        if row:
            ch = _wk_chain_load(row[0]['src_chain'])
            # 迁移生成的**单节点 legacy 链**不可靠（旧数据来源可能就是提交人自己）→ 不用；
            # 多节点或含真实提交节点的链才继承，保证链条真实完整。
            if ch and (len(ch) > 1 or any(not n.get('legacy') for n in ch)):
                # T-267i439（用户 2026-12-18 15:11「来源链条依旧不完整」）：
                #   历史报告链常缺「该报告提交人」本身（旧数据只存事项负责人，如 [计涛涛]）→ 补到链尾
                _sub = (row[0]['username'] or '').strip()
                _sub_nm = _wk_member_name(_sub) if _sub else ''
                if _sub and _sub_nm and not any(str(n.get('name') or '') == _sub_nm for n in ch):
                    _sgrp = _wk_node_name(int(row[0]['node_id'] or 0)) or group or ''
                    ch = ch + [{'name': _sub_nm, 'account': _sub, 'role': row[0]['role_key'] or '',
                                'at': '', 'group': _sgrp, 'prev': len(ch) - 1}]
                # 老节点缺组名 → 用**事项归属小组**补（不写库，仅本次下发）
                for n in ch:
                    if not n.get('group'):
                        n['group'] = group or ''
                return ch
    return _wk_chain_from_names(owner_names, group)


def _wk_backfill_src_label(items, owner):
    """T-267i366：老数据没有 src_label 时，按「来源人所在小组」补出「组名-姓名」用于展示。
    来源人按姓名反查账号；查不到或非单人名则退回报告所属节点。"""
    _nm2acc = None
    for it in items or []:
        # T-267i402：链字段统一转为数组下发
        it['src_chain'] = _wk_chain_load(it.get('src_chain'))
        # T-267i411：合并行的逐事项明细（links / src 分行）→ 对象下发
        try:
            it['row_meta'] = json.loads(it.get('row_meta') or '{}') or {}
        except Exception:
            it['row_meta'] = {}
        # T-267i404：节点缺组名时用**事项归属小组**补（展示用，不改库）
        if it['src_chain']:
            _g_it = _wk_chain_group_of_item(it.get('src_card'))
            for _n in it['src_chain']:
                if not _n.get('group'):
                    _n['group'] = _g_it
        nm = str(it.get('src_name') or '').strip()
        if not nm or ';' in nm:
            continue
        # T-267i401：标签与来源人不一致（历史错标，如「内控组-施志娴」配来源「计涛涛」）
        #   → 重新按来源人计算，不能因为「已有标签」就跳过。
        _lab = str(it.get('src_label') or '').strip()
        if _lab and (_lab == nm or _lab.endswith('-' + nm)):
            continue
        if _nm2acc is None:
            _nm2acc = {r['name']: r['account'] for r in dbq('SELECT name, account FROM team_members')}
        _acc = _nm2acc.get(nm)
        _nid = _wk_row_target_node(it, _acc or owner, 0) if _acc else 0
        _grp = _wk_node_name(_nid) if _nid else ''
        # T-267i379（用户 2026-12-11）：取不到「事项所属小组」（人不在小组架构内）→ 用**岗位名**：
        #   中心骨干-郭柳红 / 总经理-余河 / 部门长-王伟娜
        if not _grp:
            _grp = _wk_role_cn(_acc or owner)
        it['src_label'] = ('%s-%s' % (_grp, nm)) if _grp else nm
    return items


def _wk_split_by_node(rows, username, fallback):
    """按目标小组节点把行分组（保持原顺序）。"""
    out = {}
    for r in rows or []:
        nid = _wk_row_target_node(r, username, fallback)
        out.setdefault(nid, []).append(r)
    return out


def _wk_node_name(node_id):
    r = dbq('SELECT name FROM org_nodes WHERE id=?', (node_id,))
    return (r[0]['name'] if r else '') or ''


def _wk_pull_card_rows(username, week, role_key=''):
    """**拉取命中的事项行**（周报拉取与「拉取按钮可用性」共用同一口径）。

    T-267i220（用户 2026-12-08「hfc 的 44 周组员拉取，没拉到工作事项2」）：
      在「本人负责的板块下的全部事项」之外，**并入本人负责的事项** ——
      事项挂在别人负责的板块下时不再漏拉（例：统筹事项/案例 板块负责人=苏春景，
      事项「工作事项2」负责人=贺凡成、周数 44/45 → 贺凡成组员阶段必须能拉到）。
      · 仅**组员阶段**并入：组长阶段按「自己负责的看板」聚合，避免与组员阶段重复；
      · 仍排除「本人是看板负责人」的看板（T-267i214 两阶段不重复拉取）；
      · 封存看板不拉；参与人仍不进周报；只取主事项（parent_id 为空）。
    返回 (mine_cols, rows)。
    """
    nm = _wk_member_name(username)
    cols = _wk_pull_scope_columns(username, role_key)
    conds, args = [], ['%' + week + '%']
    for c in cols:
        conds.append('(cd.board_id=? AND cd.column_id=?)')
        args += [c['board_id'], c['column_id']]
    out = {}
    if conds:
        for r in dbq(f'''SELECT cd.card_id AS card_id, cd.card_name AS item,
                              cd.board_id AS board_id, cd.column_id AS column_id,
                              cd.owner AS owner
                       FROM cards cd
                       WHERE cd.deleted=0 AND IFNULL(cd.parent_id,'')='' AND cd.week_no LIKE ?
                         AND ({" OR ".join(conds)})''', tuple(args)):
            out[r['card_id']] = dict(r)
    if (role_key or '').strip() == 'member':
        own_bids = _wk_member_excluded_boards(username)
        # 事项负责人可能是**多人**（`;`/`、`/`,` 分隔）→ SQL 取当周候选后在 Python 侧拆分比对，
        #   避免 LIKE 子串误命中（如「王伟」命中「王伟娜」）
        for r in dbq('''SELECT cd.card_id AS card_id, cd.card_name AS item,
                              cd.board_id AS board_id, cd.column_id AS column_id,
                              cd.owner AS owner
                       FROM cards cd JOIN boards b ON b.board_id=cd.board_id
                       WHERE cd.deleted=0 AND IFNULL(cd.parent_id,'')='' AND cd.week_no LIKE ?
                         AND IFNULL(b.archived,0)=0 AND LENGTH(IFNULL(cd.owner,''))>0''',
                     ('%' + week + '%',)):
            if r['board_id'] in own_bids:
                continue
            if _wk_board_idle(r['board_id']):
                continue                   # T-267i274：闲置看板的事项不进周报
            _owners = {x.strip() for x in
                       (r['owner'] or '').replace('；', ';').replace('，', ',')
                       .replace('、', ',').replace(';', ',').split(',') if x.strip()}
            if username not in _owners and nm not in _owners:
                continue
            out.setdefault(r['card_id'], dict(r))
    return cols, list(out.values())


def _wk_node_type(node_id):
    """节点类型（group / special / dept / center）；查不到返回空串。"""
    if not node_id:
        return ''
    r = dbq('SELECT node_type FROM org_nodes WHERE id=? LIMIT 1', (int(node_id),))
    return (r[0]['node_type'] or '') if r else ''


def _wk_member_group_options(username, week):
    """T-267i261（用户 2026-12-09）：组员**涉及的小组**清单 —— 供组员页勾选后按组拉取。

    来源：① 组员岗位任命所在组；② 跨组协同看板所属组；③ 拉取范围（板块负责人 / 本人负责事项）涉及的组。
    附当周可拉事项条数（count=0 的小组前端提示「该组当周无汇报事项」）。
    """
    out = {}
    for r in dbq("""SELECT a.node_id AS node_id FROM org_appointments a
                   JOIN team_members m ON m.id=a.member_id
                   WHERE m.account=? AND a.role_key='member'""", (username,)):
        out[int(r['node_id'])] = 'own'
    for b in dbq("SELECT board_id, collab_accounts FROM boards WHERE IFNULL(collab_accounts,'')<>''"):
        accs = [x.strip() for x in (b['collab_accounts'] or '').replace('；', ',').replace(';', ',').split(',') if x.strip()]
        if username in accs:
            nid = _wk_board_group_node(b['board_id'])
            if nid:
                out.setdefault(int(nid), 'collab')
    cols, rows = _wk_pull_card_rows(username, week, 'member')
    cnt = {}
    for r in rows:
        nid = _wk_row_target_node(r, username, 0)
        if nid:
            cnt[nid] = cnt.get(nid, 0) + 1
            out.setdefault(int(nid), 'own')
    for c in cols:
        nid = _wk_board_group_node(c['board_id'], username)
        if nid:
            out.setdefault(int(nid), 'own')
    res = [{'node_id': nid, 'name': _wk_node_name(nid), 'kind': kind, 'count': cnt.get(nid, 0),
            'node_type': _wk_node_type(nid)}
           for nid, kind in out.items()]
    # T-267i285（用户 2026-12-10）：组员页小组排序 = **常规 → 专项 → 协同**（同类按名称）
    def _rank(g):
        if g['kind'] == 'collab':
            return 2
        return 1 if (g.get('node_type') == 'special') else 0
    res.sort(key=lambda x: (_rank(x), x['name']))
    return res


def _wk_pull_state(username, week, role_key=''):
    """当前用户在当前周是否有可拉取事项 → (pullable, reason)。

    T-267i162（2026-12-04 用户口径）：不是任何板块负责人，或负责的板块当周没有任何
    事项 → 【拉取】按钮置灰不可按。reason：'no_column'（无有效板块负责人）/
    'no_cards'（板块当周无事项）/''（可拉取）。
    与 /api/weekly/pull 的取数口径完全一致（同一 _weekly_owned_columns + 同一周过滤）。
    """
    cols, rows = _wk_pull_card_rows(username, week, role_key)
    if not cols and not rows:
        return False, 'no_column'
    return (True, '') if rows else (False, 'no_cards')


def _wk_ancestor_chain(node_id):
    out, seen, cur = [], set(), node_id
    while cur and cur not in seen:
        out.append(cur)
        seen.add(cur)
        r = dbq('SELECT parent_id FROM org_nodes WHERE id=?', (cur,))
        cur = r[0]['parent_id'] if r else 0
    return out


def _wk_appt_on(node_id, role_key):
    rows = dbq('''SELECT a.node_id AS node_id, a.role_key AS role_key, m.account AS account, m.name AS name
                  FROM org_appointments a JOIN team_members m ON m.id=a.member_id
                  WHERE a.node_id=? AND a.role_key=?''', (node_id, role_key))
    if not rows:
        return None
    d = dict(rows[0])
    d['level'] = _WEEKLY_LVL.get(d['role_key'], 0)
    return d


def _wk_find_reviewer(start_node_id, prefer):
    """沿祖先链（含起点）按岗位优先序找审核人"""
    for nid in _wk_ancestor_chain(start_node_id):
        for rk in prefer:
            hit = _wk_appt_on(nid, rk)
            if hit:
                return hit
    return None


def _wk_split_names(v):
    return {x.strip() for x in re.split('[,;，；/]', v or '') if x.strip()}


def _wk_member_belongs_node(account, node_id):
    """T-267i259（用户 2026-12-09「不能只靠名称，要依据完整的架构链条」）：
    成员是否确实属于这个小组节点 —— 组名命中**且**所属部门名与该组父部门一致。

    背景：架构里存在同名小组（管理部/税务组、核算部/税务组），只按组名绑定会把
    核算部税务组的人串到管理部税务组长的集成列表里。
    """
    node = dbq('SELECT name, parent_id FROM org_nodes WHERE id=?', (int(node_id or 0),))
    if not node:
        return False
    row = dbq('SELECT departments, workgroups FROM team_members WHERE account=?', (account,))
    if not row:
        return False
    deps = _wk_split_names(row[0]['departments'])
    grps = _wk_split_names(row[0]['workgroups'])
    if node[0]['name'] not in grps:
        return False
    if deps:
        par = dbq('SELECT name FROM org_nodes WHERE id=?', (node[0]['parent_id'] or 0,))
        if par and par[0]['name'] not in deps:
            return False                      # 同名组但部门不符 → 不是本组的人
    return True


def _wk_bound_accounts(node_names):
    """部门/组名绑定成员（有账号、在职）—— 周报链组员来源之二（任命之外）。
    team_members.departments / workgroups 含节点名即视为该架构下的组员。"""
    names = [x for x in set(node_names or []) if x]
    if not names:
        return []
    ors = ' OR '.join(["IFNULL(m.departments,'') LIKE '%'||?||'%'"] * len(names) +
                      ["IFNULL(m.workgroups,'') LIKE '%'||?||'%'"] * len(names))
    return dbq(f'''SELECT DISTINCT m.account AS account, m.name AS name FROM team_members m
        JOIN users u ON u.username=m.account
        WHERE ({ors}) AND IFNULL(m.account,'')!='' AND IFNULL(m.status,'')!='departed' ''',
        names + names)


def _weekly_context(username, role_pick=''):
    """当前用户的周报链上下文（默认取最高层级岗位；role_pick 指定岗位时以该岗位为锚——
    T-250z2 多角色切换：链条点击自己的环节切换编辑视角，审核链/下级/流程随锚点变化）。"""
    # T-267i202：允许跨组兼职后，同一岗位可能在多个节点（常规组 + 专项组）——
    #   周报上下文默认取**常规小组**（专项组是临时协作，不抢主链）。
    rows = dbq('''SELECT a.node_id AS node_id, a.role_key AS role_key, n.name AS node_name
                  FROM org_appointments a JOIN org_nodes n ON n.id=a.node_id
                  JOIN team_members m ON m.id=a.member_id WHERE m.account=?
                  ORDER BY CASE n.node_type WHEN 'group' THEN 0 WHEN 'special' THEN 1 ELSE 2 END,
                           n.id''', (username,))
    # T-267i210（用户 2026-12-07「专项小组的架构未在周报中生效」）：
    #   同一岗位可能在多个节点（常规组 + 专项组）→ 候选键改为 (role_key, node_id)，
    #   全部保留；`pick` = 前端切换视角用的令牌（同岗位多节点时带 @node_id）。
    #   默认锚点仍是**常规小组优先**（上面的 ORDER BY），与既有口径一致。
    cands, order = {}, []
    for r in rows:
        lv = _WEEKLY_LVL.get(r['role_key'])
        if not lv:
            continue
        # T-267i234：名下有看板的组长才是周报链节点；无看板组长的岗位不进 my_roles（不能切到空视角）
        if r['role_key'] == 'group_leader' and not _wk_leader_node_valid(username):
            continue
        d = dict(r)
        d['level'] = lv
        key = (r['role_key'], int(r['node_id'] or 0))
        if key in cands:
            continue
        cands[key] = d
        order.append(key)
    _cnt = {}
    for _k in order:
        _cnt[_k[0]] = _cnt.get(_k[0], 0) + 1
    for _k, _d in cands.items():
        _d['pick'] = _k[0] if _cnt[_k[0]] == 1 else '%s@%d' % (_k[0], _k[1])
    best = None
    if role_pick:
        if '@' in role_pick:
            _rk, _, _ns = role_pick.partition('@')
            try:
                best = cands.get((_rk, int(_ns)))
            except ValueError:
                best = None
        if not best:
            for key in order:
                if key[0] == role_pick:
                    best = cands[key]
                    break
    else:
        for key in order:
            if best is None or cands[key]['level'] > best['level']:
                best = cands[key]
    if not best and not is_admin(username):
        # T-250 本地化：无链岗位任命者按**部门/组绑定**视为组员（周报链覆盖全体成员）
        mrow = dbq('SELECT departments, workgroups FROM team_members WHERE account=?', (username,))
        if mrow:
            names = {x.strip() for x in re.split('[,;，；/]', (mrow[0]['departments'] or '') + ',' + (mrow[0]['workgroups'] or ''))
                     if x.strip()}
            if names:
                marks = ','.join('?' * len(names))
                _rows = [dict(r) for r in dbq(f"""SELECT id, name, node_type, parent_id FROM org_nodes WHERE name IN ({marks})
                               ORDER BY CASE node_type WHEN 'group' THEN 0 WHEN 'dept' THEN 1 ELSE 2 END, sort""",
                           list(names))]
                # T-267i259：同名组（管理部/税务组 vs 核算部/税务组）→ 优先父部门命中本人部门的那个
                _deps = {x.strip() for x in re.split('[,;，；/]', (mrow[0]['departments'] or '')) if x.strip()}
                node = None
                if _deps:
                    for _r in _rows:
                        if _r['node_type'] in ('group', 'special'):
                            _p = dbq('SELECT name FROM org_nodes WHERE id=?', (_r['parent_id'] or 0,))
                            if _p and _p[0]['name'] in _deps:
                                node = _r
                                break
                        elif _r['node_type'] == 'dept' and _r['name'] in _deps:
                            node = _r
                            break
                if node is None and _rows:
                    node = _rows[0]
                if node:
                    best = {'node_id': node['id'], 'role_key': 'member', 'level': 1,
                            'node_name': node['name'], 'pick': 'member'}
    if not best:
        return None
    nid, lv = best['node_id'], best['level']
    # T-267i92：链 5 级 —— 组员→组长→部门文书→部门长→中心文书（中心文书=链末）
    if lv == 1:      # 组员 → 组长（无有效组长则沿链上溯）
        reviewer = _wk_valid_leader_on(nid) or \
            _wk_find_reviewer(nid, ['dept_clerk', 'dept_head', 'center_clerk'])
    elif lv == 2:    # 组长 → 部门文书 → 部门长 → 中心文书
        reviewer = _wk_find_reviewer(nid, ['dept_clerk', 'dept_head', 'center_clerk'])
    elif lv == 3:    # 部门文书 → 部门长 → 中心文书
        reviewer = _wk_appt_on(nid, 'dept_head') or \
            _wk_find_reviewer(nid, ['center_clerk'])
    elif lv == 4:    # 部门长 → 中心文书
        reviewer = _wk_find_reviewer(nid, ['center_clerk'])
    else:
        reviewer = None   # 中心文书 = 链末（最后处理人）
    if reviewer:
        reviewer['role_name'] = _WEEKLY_ROLE_NAME.get(reviewer['role_key'], '')
    best['reviewer'] = reviewer
    best['role_name'] = _WEEKLY_ROLE_NAME.get(best['role_key'], '')
    # T-250z2：多角色人员——下发全部周报岗位（前端链条上自己的环节可点击切换）
    # T-267i210：同一岗位多节点（常规组/专项组）各自一条，`pick` 供前端精确切换
    best['my_roles'] = [{'role_key': cands[k]['role_key'],
                         'role_name': _WEEKLY_ROLE_NAME.get(cands[k]['role_key'], ''),
                         'level': cands[k]['level'], 'node_id': cands[k]['node_id'],
                         'node_name': cands[k]['node_name'],
                         'pick': cands[k]['pick']} for k in order]
    return best


def _wk_report_of(week, username):
    """取本人该周周报——T-263 多草稿模型：正式件（已提交/已审核/归档）优先，否则取最新草稿/打回行"""
    rows = dbq('''SELECT * FROM weekly_reports WHERE week=? AND username=?
                  ORDER BY CASE WHEN status IN ('submitted','reviewed','archived') THEN 0 WHEN status='rejected' THEN 1 ELSE 2 END,
                           id DESC LIMIT 1''', (week, username))
    return dict(rows[0]) if rows else None


def _wk_special_node_ids() -> set:
    """专项小组节点 id 集合（T-267i210：专项组的周报行按节点隔离，互不覆盖）。"""
    return {int(r['id']) for r in
            dbq("SELECT id FROM org_nodes WHERE node_type='special' AND IFNULL(deleted,0)=0")}


def _wk_owned_board_ids(username: str) -> set:
    """本人作为**看板负责人**的看板 id 集合（账号逗号/分号分隔均可命中）。"""
    out = set()
    for b in dbq('SELECT board_id, owner FROM boards'):
        owners = {x.strip() for x in
                  (b['owner'] or '').replace('，', ',').replace('；', ';').replace(';', ',').split(',')
                  if x.strip()}
        if username in owners:
            out.add(b['board_id'])
    return out


def _wk_has_leader_role(username: str) -> bool:
    """本人是否有**组长**岗位（决定「自己负责的看板」能否在组长阶段拉到）。"""
    return bool(dbq("""SELECT 1 AS hit FROM org_appointments a
                       JOIN team_members m ON m.id=a.member_id
                       WHERE m.account=? AND a.role_key='group_leader' LIMIT 1""", (username,)))


def _wk_leader_node_valid(account: str) -> bool:
    """组长岗位是否具备**周报链节点资格** —— T-267i234（用户 2026-12-08）：
    「hfc 虽然是组长，但名下没有任何负责的看板，这种情况不应该有组长的节点」。

    组长节点的动作 = 拉取/集成自己负责的看板（T-267i213 锚定 boards.owner）；
    名下无看板 → 该节点没有任何可做的事，既不作为自己的上报环节，也不作为他人的审核人。
    """
    return bool(_wk_owned_board_ids(account))


def _wk_valid_leader_on(node_id):
    """该节点上**有效**的组长（名下有负责的看板）；多个组长时取第一个有效的，无则 None。"""
    rows = dbq('''SELECT a.node_id AS node_id, a.role_key AS role_key, m.account AS account, m.name AS name
                  FROM org_appointments a JOIN team_members m ON m.id=a.member_id
                  WHERE a.node_id=? AND a.role_key='group_leader' ORDER BY a.id''', (node_id,))
    for r in rows:
        if _wk_leader_node_valid(r['account']):
            d = dict(r)
            d['level'] = _WEEKLY_LVL.get(d['role_key'], 0)
            return d
    return None


def _wk_member_excluded_boards(username: str) -> set:
    """组员阶段需要**隔离**的看板：本人是看板负责人 **且** 本人有组长岗位。

    T-267i221（用户 2026-12-08「隔离不拉取的是自己作为看板负责人的板块事项，
    这部分事项作为组长时拉取，不至于重复」）：
      · 有组长岗位 → 这些看板在组长阶段拉，组员阶段隔离（两阶段不重复）；
      · **没有组长岗位** → 组长阶段根本不存在，若仍隔离会永久漏拉 → 不隔离。
    """
    if not _wk_has_leader_role(username):
        return set()
    return _wk_owned_board_ids(username)


def _wk_leader_board_ids(username: str):
    """T-267i252（用户 2026-12-09）：本人作为**组长**的节点所绑定的看板集合。

    组长阶段只处理「本组看板」的事项；其他小组的事项要切到组员身份提交。
    """
    nodes = {int(r['node_id']) for r in dbq(
        """SELECT a.node_id AS node_id FROM org_appointments a
           JOIN team_members m ON m.id=a.member_id
           WHERE m.account=? AND a.role_key='group_leader'""", (username,))}
    if not nodes:
        return set()
    out = set()
    for b in dbq("SELECT board_id FROM boards WHERE IFNULL(archived,0)=0"):
        if _wk_board_group_node(b['board_id']) in nodes:
            out.add(b['board_id'])
    return out


def _wk_board_idle(board_id):
    """T-267i274（用户 2026-12-09「闲置的看板，不列入周报集成或拉取的范围」）：
    看板未绑定任何小组 = 闲置 → 其板块/事项不进周报拉取与集成（无处可送审）。
    """
    return not _wk_board_group_node(board_id)


def _wk_pull_scope_columns(username: str, role_key: str = ''):
    """周报**拉取**范围（按角色区分）—— T-267i214 / T-267i221 / T-267i421：

      · 组员(member)：本人负责的板块，**排除「本人是看板负责人」的看板**
        （这些留给「组长」阶段拉，保证同一人在组员/组长两个节点之间不重复拉取）；
        本人没有组长岗位时不做该隔离（否则永远拉不到）。
      · **组长及以上（含文书/部门长/中心/总经理/无角色）：本人直接负责的板块**
        （T-267i421：不再按看板整片拉取 —— 与「集成下级」带入的行重复、来源链被拆断）。
    """
    rk = (role_key or '').strip()
    if rk == 'member':
        excl = _wk_member_excluded_boards(username)
        return [c for c in _weekly_owned_columns(username)
                if c['board_id'] not in excl and not _wk_board_idle(c['board_id'])]
    # T-267i421（用户 2026-12-14 18:02「选了【我】之后的集成范围」）：
    #   **组长及以上只拉本人直接负责的板块**（board_columns.owner = 本人），
    #   不再把「本人负责的看板」下的全部板块都拉一遍 —— 否则与「集成下级」已带入的行重复，
    #   重复行还会把同一事项拆成两条、来源链因此不完整。
    #   注：看板下没有指定负责人的板块不再由组长兜底（应先在板块上指定负责人）。
    return [c for c in _weekly_owned_columns(username) if not _wk_board_idle(c['board_id'])]


def _wk_special_leader_covers(leader: str, member: str) -> bool:
    """T-267i212（用户 2026-12-08「为什么不是审核人」）：leader 是否是 member 所在
    **专项小组**的组长。

    背景：跨组兼职的组员只提交一份周报（通常挂在常规组），但专项组长在合并列表里
    也能看到他，点【审核】却因审核边是常规组组长而 403。这里给专项组长**协同审核**
    资格（组员层 level=1 才生效），避免「显示了已提交却看不了」的矛盾。
    """
    rows = dbq("""SELECT 1 AS hit
                   FROM org_appointments a1
                   JOIN org_appointments a2 ON a2.node_id=a1.node_id
                   JOIN org_nodes n ON n.id=a1.node_id
                   JOIN team_members m1 ON m1.id=a1.member_id
                   JOIN team_members m2 ON m2.id=a2.member_id
                   WHERE m1.account=? AND a1.role_key='group_leader'
                     AND m2.account=? AND a2.role_key='member'
                     AND n.node_type='special' AND IFNULL(n.deleted,0)=0
                   LIMIT 1""", (leader, member))
    return bool(rows)


def _wk_pick_level_row(rows, node_id=0):
    """从「同人同周同层级」的多行里挑出当前视角对应的一行。

    · 指定**专项小组**节点 → 只认该节点的行（专项组独立成链，不覆盖常规组周报）；
    · 指定常规节点 → 优先本节点行，其次非专项行；
    · 未指定（管理端聚合）→ 优先非专项行，没有则取任意行。
    """
    if not rows:
        return None
    sp = _wk_special_node_ids()
    nid = int(node_id or 0)
    if nid and nid in sp:
        return next((r for r in rows if int(r['node_id'] or 0) == nid), None)
    if nid:
        same = [r for r in rows if int(r['node_id'] or 0) == nid]
        if same:
            return same[0]
    reg = [r for r in rows if int(r['node_id'] or 0) not in sp]
    if reg:
        return reg[0]
    return None if nid else rows[0]


def _wk_report_of_level(week, username, level, node_id=0):
    """T-267i41 角色隔离：本人该周**该层级**的周报（正式件优先，否则最新草稿/打回行）。
    多角色人员各层级的行互不可见——组长层提交状态不得泄漏到文书视角。
    T-267i210：node_id 给定时按节点细分（专项小组行独立；常规视角不会串到专项行）。"""
    rows = dbq('''SELECT * FROM weekly_reports WHERE week=? AND username=? AND level=?
                  ORDER BY CASE WHEN status IN ('submitted','reviewed','archived') THEN 0 WHEN status='rejected' THEN 1 ELSE 2 END,
                           id DESC''', (week, username, level))
    r = _wk_pick_level_row(rows, node_id)
    return dict(r) if r else None


def _wk_week_archived(week):
    """T-263：该周是否已被中心文书一键归档（归档周全链路只读）"""
    return bool(dbq('SELECT week FROM weekly_archive WHERE week=?', (week,)))


def _wk_snapshot_week(week):
    """T-267i360（用户 2026-12-11）：归档即**历史快照** —— 把当周每份周报的展示信息
    （姓名 / 小组名 / 角色名 / 标题）固化下来，之后人员或架构调整都不再影响历史展示。"""
    import json as _json
    rows = dbq('SELECT id, username, name, role_key, node_id, title FROM weekly_reports WHERE week=?', (week,))
    for r in rows:
        snap = {'name': _wk_member_name(r['username']) or (r['name'] or ''),
                'node_name': _wk_node_name(int(r['node_id'] or 0)),
                'role_key': r['role_key'] or '',
                'title': r['title'] or ''}
        dbe('UPDATE weekly_reports SET snap_json=? WHERE id=?', (_json.dumps(snap, ensure_ascii=False), r['id']))
    return len(rows)


def _wk_report_row(rid):
    """按主键取单行 dict（T-263：dbq 返回 list，取行统一走这里）"""
    rows = dbq('SELECT * FROM weekly_reports WHERE id=?', (rid,))
    return dict(rows[0]) if rows else None


# T-267i84：周报字段长度上限（与前端 WK_MAX 同口径）——合并后文本可能变长，
#   放宽此处截断（原 board 80 / item 200 / progress 2000 / src_card 500 / src_name 200），
#   由前端在保存/提交前拦截超限内容（弹窗提示），避免服务端静默截断丢数据。
# T-267i91：周报字段上限改为**读配置表**（超管在【字数限制】页可改）——
#   wk_board / wk_done 分别对应「主要事项（板块）」「完成情况」两个可配置字段；
#   item / src_card / src_name 暂无独立配置项，沿用默认值。
WK_FIELD_DEFAULTS = {'board': 500, 'item': 1000, 'progress': 9000, 'src_card': 2000, 'src_name': 500}


def _wk_field_max():
    """取周报各字段上限：可配置字段读 text_field_limits，其余用默认值。"""
    m = dict(WK_FIELD_DEFAULTS)
    try:
        cfg = text_limit_stored_map()
    except Exception:
        return m
    # T-267i101：max=0 表示**无限制**，不能 `or 默认值` 回退——
    #   否则用户在【字数限制】页设为「无限制」后，后端反而继续按默认上限拦截。
    if 'wk_board' in cfg:
        m['board'] = cfg['wk_board'].get('max', 0)
    if 'wk_done' in cfg:
        m['progress'] = cfg['wk_done'].get('max', 0)
    return m


def _wk_validate_content(content):
    """T-265：除备注外全部字段必填——至少一行有效内容，行内 板块/完成情况 不得为空。
    完全空行忽略；校验通过返回有效行集（空行已剔除）。
    T-267i84：字段长度超限直接拒绝（不再静默截断丢数据）。
    T-267i105（用户 2026-12-03）：①行号改为**类别内序号**（与前端表格显示一致，
      原 enumerate(eff,1) 是跨类别全局序号、且跳过空行 → 报「第 9 行」而用户看到的是第 3 行）；
      ②**一次性收集全部问题**（原遇到第一个就抛，改完一个又报一个）；
      ③明确列出未填的列名。"""
    eff = [r for r in (content or [])
           if any(str(r.get(k, '') or '').strip() for k in ('board', 'item', 'progress'))]
    if not eff:
        raise HTTPException(400, '请至少填写一行周报内容（主要事项（板块） / 完成情况）')
    errs = []
    cat_seq = {}          # 类别 → 该类已计到的行号（与前端表格「类别内第 N 行」一致）
    for r in eff:
        cat = (str(r.get('category') or '').strip()) or '未分类'
        cat_seq[cat] = cat_seq.get(cat, 0) + 1
        pos = cat_seq[cat]
        # T-267i106（用户 2026-12-04）：**事项链接**也是必填项
        miss = [n for kk, n in (('board', '主要事项（板块）'), ('progress', '完成情况'),
                                ('src_card', '事项链接'))
                if not str(r.get(kk, '') or '').strip()]
        if miss:
            errs.append('「%s」第 %d 行：%s 未填' % (cat, pos, '、'.join(miss)))
            continue          # 必填未过 → 该行不再做长度校验（避免重复报）
        for fld, label in (('board', '主要事项（板块）'), ('item', '事项'), ('progress', '完成情况'),
                           ('src_card', '事项链接'), ('src_name', '来源')):
            n = len(str(r.get(fld, '') or ''))
            mx = _wk_field_max().get(fld, 0)
            if mx and n > mx:
                errs.append('「%s」第 %d 行：%s %d/%d 字，超出 %d 字' % (cat, pos, label, n, mx, n - mx))
    if errs:
        head = '必填项 / 字数校验未通过（共 %d 处）：' % len(errs) if len(errs) > 1 else '校验未通过：'
        raise HTTPException(400, head + '\n' + '\n'.join(errs[:12])
                            + ('\n… 还有 %d 处，请先修正以上内容' % (len(errs) - 12) if len(errs) > 12 else ''))
    return eff


def _wk_official_of(week, username, level, node_id=0):
    """本人该周该层级的正式件（已提交/已审核/归档；T-263 提交转正目标行）"""
    rows = dbq('''SELECT * FROM weekly_reports WHERE week=? AND username=? AND level=?
                  AND status IN ('submitted','reviewed','archived') ORDER BY id DESC''',
               (week, username, level))
    r = _wk_pick_level_row(rows, node_id)
    return dict(r) if r else None


def _wk_official_of_node(week, username, level, node_id):
    """T-267i248-bis（用户 2026-12-09）：**严格按节点**取正式件 —— 组员跨组拆分专用。

    _wk_official_of 在目标节点没有行时会回退到「本层级任意常规行」，
    拆分场景下会把 G1 的已提交行误当成 G2 的 → G2 分片被跳过（表现为「提交成功但没提」）。
    """
    rows = dbq("SELECT * FROM weekly_reports WHERE week=? AND username=? AND level=? AND node_id=?"
               " AND status IN ('submitted','reviewed','archived') ORDER BY id DESC",
               (week, username, level, int(node_id or 0)))
    return dict(rows[0]) if rows else None


def _wk_editable_of_node(week, username, level, node_id):
    """T-267i347（用户 2026-12-11「为什么会有两个重复的」）：该节点上的**草稿/打回**行 ——
    拆分提交时优先复用它，别新建一份（原逻辑只找正式件，打回行找不到 → 每次重交都多一条）。"""
    rows = dbq("SELECT * FROM weekly_reports WHERE week=? AND username=? AND level=? AND node_id=?"
               " AND status IN ('draft','rejected') ORDER BY id DESC",
               (week, username, level, int(node_id or 0)))
    return dict(rows[0]) if rows else None


def _wk_new_draft(week, username, ctx):
    """T-263：新建一份草稿行，显示名 = 周-草稿N（同人同周按存量草稿数递增）"""
    r = dbq("SELECT COUNT(*) AS n FROM weekly_reports WHERE week=? AND username=? AND status IN ('draft','rejected')",
            (week, username))
    n = (r[0]['n'] if r else 0) + 1
    cur = dbe('''INSERT INTO weekly_reports (week, username, name, level, role_key, node_id, status, title)
                 VALUES (?,?,?,?,?,?, 'draft', ?)''',
              (week, username, _wk_member_name(username), ctx['level'], ctx['role_key'], ctx['node_id'],
               '%s-草稿%d' % (week, n)))
    return cur.lastrowid


def _wk_status_of(week, username, level=None, node_id=0):
    """T-267i41：level 给定时取该层级行的状态（角色隔离——多角色者各层互不串）"""
    if level is not None:
        r = _wk_report_of_level(week, username, level, node_id)
        return r['status'] if r else ''
    r = _wk_report_of(week, username)
    return r['status'] if r else ''


def _wk_reviewer_edge(rk, node_id):
    """T-261 角色隔离：候选人以其节点上的岗位 rk 计算链上审核边（而非其全局最高岗位）——
    兼任多岗者按其在该节点的岗位定位审核人，避免跨角色串用。
    T-267i41：补齐 dept_head/center_clerk/gm 的边定义（与 _weekly_context 各层审核人口径一致），
    否则中心级链路（部门长件→中心文书审）会被判无审核边。"""
    # T-267i92：链 5 级（gm/center_head 已移出周报链）
    if rk == 'member':
        # T-267i234：名下有看板的组长才是有效节点；无看板组长 → 沿链上溯到文书
        return _wk_valid_leader_on(node_id) or \
            _wk_find_reviewer(node_id, ['dept_clerk', 'dept_head', 'center_clerk'])
    if rk == 'group_leader':
        return _wk_find_reviewer(node_id, ['dept_clerk', 'dept_head', 'center_clerk'])
    if rk == 'dept_clerk':
        return _wk_appt_on(node_id, 'dept_head') or \
            _wk_find_reviewer(node_id, ['center_clerk'])
    if rk == 'dept_head':
        return _wk_find_reviewer(node_id, ['center_clerk'])
    return None   # center_clerk 链末（中心文书=最后处理人）


def _wk_collab_members_on(node_id):
    """T-267i250（用户 2026-12-09）：该小组节点下看板的**跨组协同人**账号。

    跨组协同（boards.collab_accounts）的人可能是**其他组的组员**，
    他们的周报分片会送到本组组长审核 —— 组长列表必须能看到他们，否则永远审不到。
    """
    nid = int(node_id or 0)
    if not nid:
        return []
    out = []
    for b in dbq("SELECT board_id, collab_accounts FROM boards "
                 "WHERE IFNULL(collab_accounts,'')<>'' AND IFNULL(archived,0)=0"):
        if _wk_board_group_node(b['board_id']) != nid:
            continue
        for acc in (b['collab_accounts'] or '').replace('；', ',').replace(';', ',').split(','):
            acc = acc.strip()
            if acc and acc not in out:
                out.append(acc)
    return out


def _wk_nodes_with_items(week):
    """本周有事项的小组节点集合（用于组长行 no_items 判定）。"""
    out = set()
    for r in dbq("SELECT board_id FROM cards WHERE IFNULL(deleted,0)=0 AND IFNULL(parent_id,'')='' "
                 "AND week_no LIKE ?", ('%' + week + '%',)):
        nid = _wk_board_group_node(r['board_id'])
        if nid:
            out.add(int(nid))
    return out


def _wk_children(username, ctx, week):
    """下一级填报人清单。T-261 角色隔离：仅返回「链上审核人 = 我本人 × 当前所选角色」的直连下级，
    全部 is_chain=1——多角色用户（如 部门文书 兼任 组长）切换视角时各角色下辖人员互不混入：
    部门文书视角只看各组长（及无组长的直报组员），自己兼任组长的小组组员只在组长视角出现。"""
    lv, nid, rk_me = ctx['level'], ctx['node_id'], ctx['role_key']
    out, seen = [], set()
    _nodes_with_items = _wk_nodes_with_items(week)
    _sp_nodes = _wk_special_node_ids()      # T-267i210：专项小组节点（去重键/取行按节点细分）

    def _add(acc, rk, cand_nid, node_name='', collab=False):
        # T-267i41 角色隔离：移除 acc==username 排除——本人兼任的**其他角色**（如文书视角下的自己-组长、
        # 部门长视角下的自己-文书）只要审核边=「我×当前角色」即作为第三人出现在下级列表，其提交视同其他下级；
        # T-267i41c：唯一例外=**自己×当前视角同岗位**（acc==username 且 rk==rk_me）——那是自己的 my 行，不是下级；
        # T-267i41d：去重键=（账号,岗位）——同人两个岗位的审核边都指向我时（如 部门长@D + 文书@D2）两条都要可见
        # T-267i210：去重键带节点（专项组与常规组同人同岗各占一行，互不吞并）
        _key = (acc, rk, int(cand_nid or 0) if int(cand_nid or 0) in _sp_nodes else 0)
        if not acc or _key in seen or (acc == username and rk == rk_me):
            return
        edge = _wk_reviewer_edge(rk, cand_nid)
        if not edge or edge['account'] != username or edge['role_key'] != rk_me:
            return                      # 审核边不是「我×当前角色」→ 不属于本视角下级
        seen.add(_key)
        lv_c = _WEEKLY_LVL.get(rk, 0)
        rep = _wk_report_of_level(week, acc, lv_c, cand_nid)   # T-267i41：该层级自己的行（不串其他层级）
        # T-267i227：**取消跨组兜底** —— 拆分流转后，每个组只认自己的分片；
        # 原来「取该层任意行」会让统筹组长看到预算组那份已审报告（误显示已审核）。
        # T-267i182（用户 2026-12-07）：**组员**当周负责的板块没有事项 → no_items=1
        #   （前端据此显示「该成员当周无汇报事项」、隐藏催促按钮、并从一键催促中剔除）。
        #   其他岗位（组长/文书/部门长）不适用该判断 —— 他们不按板块拉取。
        no_items = False
        if rk == 'member':
            try:
                _ok_pull, _why = _wk_pull_state(acc, week, 'member')
                no_items = not _ok_pull
            except Exception:
                no_items = False
        elif rk == 'group_leader':
            # T-267i351（用户 2026-12-11「为何状态不一致」）：组长分片也按**自身行数**判定 ——
            #   与周报历史（`no_items = 事项数==0`）统一口径，避免「集成列表=已审核、历史=无事项」两处打架。
            #   未成稿时才退回「该小组当周有没有看板事项」（T-267i293）。
            try:
                if rep:
                    _cnt = dbq('SELECT COUNT(*) c FROM weekly_report_items WHERE report_id=?',
                               (rep['id'],))[0]['c']
                    no_items = (_cnt == 0)
                else:
                    no_items = int(cand_nid or 0) not in _nodes_with_items
            except Exception:
                no_items = False
        if collab:
            # 跨组协同人：不在本组拉取范围内，`no_items` 只按「是否已有分片」判断
            no_items = rep is None
        # T-267i253（用户 2026-12-09）：打回时间 = 最新 reject / 反审核（unreview）留痕时间
        _rej_at = ''
        if rep and rep['status'] == 'rejected':
            _rj = dbq("SELECT created_at FROM weekly_report_flows WHERE report_id=? "
                      "AND action IN ('reject','unreview') ORDER BY id DESC LIMIT 1", (rep['id'],))
            _rej_at = (_rj[0]['created_at'] or '') if _rj else ''
        _sl_nodes, _sl_status = [], {}
        for _sr in dbq("""SELECT node_id, status FROM weekly_reports
                          WHERE week=? AND username=? AND level=?
                          ORDER BY CASE WHEN status IN ('submitted','reviewed','archived') THEN 0 WHEN status='rejected' THEN 1 ELSE 2 END,
                                   id DESC""", (week, acc, lv_c)):
            _sn = int(_sr['node_id'] or 0)
            if _sn and _sn not in _sl_status:
                _sl_status[_sn] = _sr['status'] or ''
                _sl_nodes.append(_sn)
        out.append({'account': acc, 'name': _wk_member_name(acc), 'role_key': rk,
                    'role_name': _WEEKLY_ROLE_NAME.get(rk, ''),
                    'level': lv_c, 'is_chain': 1,
                    'node_id': int(rep['node_id']) if (rep and rep.get('node_id')) else int(cand_nid or 0),
                    'node_name': node_name or '',          # 所属架构节点（看板分组）
                    'node_type': _wk_node_type(int(rep['node_id']) if (rep and rep.get('node_id')) else int(cand_nid or 0)),
                    'status': rep['status'] if rep else '',
                    'report_id': int(rep['id']) if rep else 0,     # T-267i457：下级报告 id（补提交重置判定用）
                    'submitted_at': (rep['submitted_at'] or '') if rep else '',   # T-267i251：提交时间（组长页排序/展示）
                    'rejected_at': _rej_at,                    # T-267i253：打回时间（reject / 反审核）
                    'no_items': bool(no_items),
                    'is_collab': bool(collab),                 # T-267i250：跨组协同人（其他组组员）
                    'extras': (rep['extras'] or '') if rep else '',
                    # T-267i437：该成员本周**有分片报告的节点**（跨组兼职者在多个组各有分片；
                    #   锁定小组视图据此判断「他是否在本组有分片」及其在本组的提交状态）
                    'slice_nodes': _sl_nodes,
                    'slice_status': _sl_status})

    if lv == 2:                     # 组长 → 本组成员（任命 ∪ 组名绑定）
        # T-267i211（用户 2026-12-08）：组长可能同时带多个组（常规组 + 专项组）——
        #   **直接合并展示两组成员**，每行带小组名称；同一人只出现一次（第一个组）。
        _lead = [r['node_id'] for r in dbq(
            '''SELECT a.node_id AS node_id FROM org_appointments a
               JOIN org_nodes n ON n.id=a.node_id
               JOIN team_members m ON m.id=a.member_id
               WHERE m.account=? AND a.role_key='group_leader' AND IFNULL(n.deleted,0)=0
               ORDER BY CASE n.node_type WHEN 'group' THEN 0 WHEN 'special' THEN 1 ELSE 2 END, n.id''',
            (username,))]
        if nid not in _lead:
            _lead.insert(0, nid)
        _added_members = set()
        for _lnid in _lead:
            gn = dbq('SELECT name FROM org_nodes WHERE id=?', (_lnid,))
            cands = []
            for r in dbq('''SELECT m.account AS account FROM org_appointments a
                            JOIN team_members m ON m.id=a.member_id
                            WHERE a.node_id=? AND a.role_key='member' ''', (_lnid,)):
                cands.append(r['account'])
            if gn:
                # T-267i184：本组**已有任命**的账号不再按组名绑定并入组员候选
                _appointed = {x['account'] for x in dbq(
                    '''SELECT DISTINCT m.account AS account FROM org_appointments a
                       JOIN team_members m ON m.id=a.member_id WHERE a.node_id=?''', (_lnid,))}
                for r in _wk_bound_accounts([gn[0]['name']]):
                    if r['account'] in _appointed:
                        continue
                    # T-267i259：同名组跨部门串人 —— 必须同时命中「部门 + 组」才算本组成员
                    if not _wk_member_belongs_node(r['account'], _lnid):
                        continue
                    cands.append(r['account'])
            for acc in cands:
                if acc in _added_members:
                    continue
                _added_members.add(acc)
                _add(acc, 'member', _lnid, gn[0]['name'] if gn else '')
            # T-267i250（用户 2026-12-09「组员也要体现跨组协同」）：本组看板的**跨组协同人**
            #   也要出现在组长列表（他们可能是别的组的组员，分片送到本组审核）
            for acc in _wk_collab_members_on(_lnid):
                if acc in _added_members:
                    continue
                _added_members.add(acc)
                _add(acc, 'member', _lnid, gn[0]['name'] if gn else '', collab=True)
    elif lv in (3, 4):              # 部门文书/部门长 → 部门子树内「审核边=我×当前角色」的直连下级
        sub = _org_node_descendants(nid) | {nid}
        marks = ','.join('?' * len(sub))
        seen_c, cands = set(), []   # T-267i41：同人多岗位逐一判定——自己兼任组长不得被自己的文书岗位遮蔽
        for r in dbq(f'''SELECT a.role_key AS role_key, m.account AS account, n.id AS node_id, n.name AS node_name
                         FROM org_appointments a JOIN team_members m ON m.id=a.member_id
                         JOIN org_nodes n ON n.id=a.node_id
                         WHERE a.node_id IN ({marks}) AND a.role_key IN ('group_leader','member','dept_clerk')
                         ORDER BY a.node_id''', list(sub)):
            key = (r['account'], r['role_key'], r['node_id'], r['node_name'])
            if key not in seen_c:
                seen_c.add(key)
                cands.append(key)
        nnames = [x['name'] for x in dbq(f'SELECT name FROM org_nodes WHERE id IN ({marks})', list(sub))]
        for r in _wk_bound_accounts(nnames):          # 绑定成员（无任命）→ 以其绑定节点的组员身份参与
            if any(c[0] == r['account'] for c in cands):
                continue
            cctx = _weekly_context(r['account'])
            if cctx and cctx['role_key'] == 'member':
                cands.append((r['account'], 'member', cctx['node_id'], cctx['node_name']))
        for acc, rk, cnid, cnn in cands:
            _add(acc, rk, cnid, cnn)
    elif lv == 5:                   # 中心文书 → 各部门长 + 无部门长部门的文书（其审核边=中心文书；
                                    # T-267i41 隔离：自己兼任部门文书时同样第三人呈现；传真实节点供审核边判定）
        for d in dbq("SELECT id, name FROM org_nodes WHERE parent_id=? AND node_type='dept'", (nid,)):
            for r in dbq('''SELECT a.role_key AS role_key, m.account AS account, n.id AS node_id, n.name AS node_name
                            FROM org_appointments a JOIN team_members m ON m.id=a.member_id
                            JOIN org_nodes n ON n.id=a.node_id
                            WHERE a.node_id=? AND a.role_key IN ('dept_head','dept_clerk')''', (d['id'],)):
                _add(r['account'], r['role_key'], r['node_id'], r['node_name'])
    # T-267i92：链 5 级 —— 中心文书(5) 已是链末，无更上级下级分支
    return out


def _wk_admin_board(week):
    """管理员全景：各中心 → 部门的提交状态聚合"""
    out = []
    for cn in dbq("SELECT id, name FROM org_nodes WHERE node_type='center' ORDER BY sort, id"):
        c = {'name': cn['name'], 'clerk': None, 'depts': []}
        ck = _wk_appt_on(cn['id'], 'center_clerk')
        if ck:
            c['clerk'] = {'name': ck['name'], 'status': _wk_status_of(week, ck['account'])}
        for dn in dbq("SELECT id, name FROM org_nodes WHERE parent_id=? AND node_type='dept' ORDER BY sort, id",
                      (cn['id'],)):
            d = {'name': dn['name'], 'head': None, 'clerk': None, 'members': 0, 'submitted': 0,
                 'reviewed_list': []}   # T-250e：已审核明细（管理员可反审核打回）
            sub = _org_node_descendants(dn['id']) | {dn['id']}
            marks = ','.join('?' * len(sub))
            leaders = set()
            for r in dbq(f'''SELECT a.role_key AS rk, m.account AS account, m.name AS name
                             FROM org_appointments a JOIN team_members m ON m.id=a.member_id
                             WHERE a.node_id IN ({marks}) AND a.role_key IN
                             ('dept_head','dept_clerk','group_leader','member')''', list(sub)):
                st = _wk_status_of(week, r['account'])
                if r['rk'] == 'dept_head' and not d['head']:
                    d['head'] = {'name': r['name'], 'account': r['account'], 'status': st}
                elif r['rk'] == 'dept_clerk' and not d['clerk']:
                    d['clerk'] = {'name': r['name'], 'account': r['account'], 'status': st}
                elif r['rk'] in ('member', 'group_leader'):
                    leaders.add(r['account'])
            nnames = [x['name'] for x in dbq(f'SELECT name FROM org_nodes WHERE id IN ({marks})', list(sub))]
            members = set(leaders)
            for r in _wk_bound_accounts(nnames):          # T-250 本地化：绑定成员计入聚合
                members.add(r['account'])
            d['members'] = len(members)
            d['submitted'] = sum(1 for a in members
                                 if _wk_status_of(week, a) in ('submitted', 'reviewed', 'archived'))
            # T-250e：已审核成员明细（含组长/组员/绑定成员）—— 管理员反审核入口
            for a in sorted(members):
                if _wk_status_of(week, a) == 'reviewed':
                    d['reviewed_list'].append({'account': a, 'name': _wk_member_name(a)})
            c['depts'].append(d)
        out.append(c)
    return out


def _wk_upsert_report(week, username, ctx, status, strict_node=False):
    """创建/更新**正式件**行（T-263：仅匹配本人该周该层级的正式件，不误抓草稿行）

    T-267i248-bis：strict_node=True 时**严格按节点**匹配（组员跨组拆分）——
    否则 G2 分片会命中 G1 的正式件并把它的 node_id 改写成 G2（G1 报告被"吞掉"）。
    """
    nm = _wk_member_name(username)
    _nid = ctx.get('node_id') or 0
    row = (_wk_official_of_node(week, username, ctx['level'], _nid) if strict_node
           else _wk_official_of(week, username, ctx['level'], _nid))
    if row:
        dbe('UPDATE weekly_reports SET name=?, level=?, role_key=?, node_id=?, status=?, updated_at=? WHERE id=?',
            (nm, ctx['level'], ctx['role_key'], ctx['node_id'], status, _wk_now(), row['id']))
        return row['id']
    cur = dbe('INSERT INTO weekly_reports (week, username, name, level, role_key, node_id, status, title) VALUES (?,?,?,?,?,?,?,?)',
              (week, username, nm, ctx['level'], ctx['role_key'], ctx['node_id'], status, week))
    return cur.lastrowid


def _wk_replace_items(rid, content):
    _wfm = _wk_field_max()          # T-267i91：读配置（一次取值，供本函数内所有行复用）
    # T-267i403（用户 2026-12-14）：**提交后来源链锁死** —— 同一报告、同一事项的行沿用已存链，
    #   不再随后续人员调整（换负责人/组织调整/重新解析）而变化；只有新链接的行才按客户端链起链。
    _frozen = {}
    for _r0 in dbq('SELECT src_card, src_chain FROM weekly_report_items WHERE report_id=?', (rid,)):
        _ch0 = _wk_chain_load(_r0['src_chain'])
        _cid0 = next((x.strip() for x in str(_r0['src_card'] or '').replace('；', ';').split(';')
                      if x.strip()), '')
        if _ch0 and _cid0:
            _frozen[_cid0] = _ch0
    dbe('DELETE FROM weekly_report_items WHERE report_id=?', (rid,))
    for i, it in enumerate(content or []):
        _cid_it = next((x.strip() for x in str(it.get('src_card') or it.get('card_id') or '')
                        .replace('；', ';').split(';') if x.strip()), '')
        # T-267i409：**合并行**（_grp='mg'）允许带合并后的完整链 —— 否则会被首张卡的旧链覆盖
        #   （链式来源叠加多行时只剩一个节点，来源列又变短）。
        _cli = _wk_chain_load(it.get('src_chain'))
        if _cid_it and _cid_it in _frozen and (it.get('_grp') or '') != 'mg':
            _old = _frozen[_cid_it]
            # T-267i412（用户 2026-12-14「手动追加事项链接后来源没按链式展示」）：
            #   链**只增不减** —— 客户端链若以已存链为前缀（仅追加新节点，如手动追加链接后
            #   来源人入链），接受客户端链；否则仍锁死沿用已存链（不覆盖、不改写历史）。
            if (_cli and len(_cli) > len(_old)
                    and all((_cli[_k].get('name') or '') == (_old[_k].get('name') or '')
                            for _k in range(len(_old)))):
                _chain = _cli
            else:
                _chain = _old
        else:
            # T-267i402：来源链随行持久化（客户端回传的链原样保留；缺失则按 src_name 起链）
            _chain = _cli
            if not _chain:
                _chain = _wk_chain_from_names(
                    [x for x in str(it.get('src_name') or '').replace('；', ';').split(';') if x.strip()])
        _src_nm_it = (_chain[-1].get('name') if _chain else '') or (it.get('src_name') or '')
        # T-267i411：合并行「未统一」时的**逐事项明细**（链接组 / 来源文本），仅展示用
        _rm = it.get('row_meta')
        if isinstance(_rm, (list, dict)):
            _rm = json.dumps(_rm, ensure_ascii=False)
        dbe('''INSERT INTO weekly_report_items (report_id, seq, category, board, item, progress, src_card, src_name, src_grp, src_label, src_chain, row_meta)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?)''',
            (rid, i, (it.get('category') or '')[:40], (it.get('board') or '')[:_wfm['board']],
             (it.get('item') or '')[:_wfm['item']], (it.get('progress') or '')[:_wfm['progress']],
             (it.get('src_card') or it.get('card_id') or '')[:_wfm['src_card']],   # T-250u：多链接「;」拼接
             _src_nm_it[:_wfm['src_name']],                                        # T-267i403：链尾姓名
             (it.get('src_grp') or it.get('_grp') or '')[:8],                      # T-250z：行来源组标记
             # T-267i378：带事项链接的行，来源组名以**服务端按看板/来源人**解析为准 ——
             #   前端可能按当前视角小组算错（组长跨组时把统筹的行标成内控组），这里丢弃前端值，
             #   读取时由 `_wk_backfill_src_label` 重新补。
             ('' if (it.get('src_card') or it.get('card_id')) else (it.get('src_label') or ''))[:60],
             _wk_chain_dump(_chain),
             str(_rm or '')[:8000]))


_WK_PROCESS_ROLES = ('dept_clerk', 'center_clerk')   # 文书 = 加工环节


def _wk_stamp_src(rid, username, role_key, node_id):
    """T-267i402（用户 2026-12-14）：**来源链** —— 提交只在链尾追加当前提交人，
    不覆盖、不删除、不合并任何历史节点（旧实现是重置 src_label，导致链路被抹掉）。"""
    _wk_chain_append_report(rid, username, role_key)
    return True


def _wk_notify(receiver, sender, kind, week, content, popup=False):
    """站内通知；week 存入 card_id 字段（消息点击按 kind 跳转周报对应界面）

    T-267i244：popup=True → 登录后除进消息列表外还要**弹窗同步**（need_popup=1，弹过即置 popup_at）。
    """
    dbe('INSERT INTO messages (receiver, sender, card_id, kind, content, need_popup) VALUES (?,?,?,?,?,?)',
        (receiver, sender, week or '', kind, content, 1 if popup else 0))


@app.get('/api/weekly/info')
def weekly_info(week: str = '', role: str = '', username: str = Depends(require_auth)):
    """我的周报上下文：层级 / 审核人 / 解锁状态 / 我的报告 / 下一级状态（role=多角色人员指定编辑岗位）"""
    week = _wk_norm_week(week or _wk_default_week())
    ctx = _weekly_context(username, role)
    # T-267i41 角色隔离：my 仅取**当前编辑层级**的行——组长层提交状态不泄漏到文书视角（反之亦然）
    my = _wk_report_of_level(week, username, ctx['level'], ctx.get('node_id') or 0)         if ctx else _wk_report_of(week, username)
    children, unlocked, chain_pend = [], True, []
    if ctx:
        children = _wk_children(username, ctx, week)
        chain = [c for c in children if c['is_chain']]
        chain_pend = [c['name'] for c in chain if c['status'] not in ('submitted', 'reviewed', 'archived')]
        unlocked = not chain_pend
        # T-267i341（用户 2026-12-11）【补提交】判定：本级提交过（submitted_at 非空）且下级在其之后提交 → 下级 late=1。
        # T-267i457（用户 2026-12-18 17:51）：
        #   ① 本级被上级打回（rejected）时，仍按本级**最后一次提交时间**判定下级补提交 ——
        #      打回只回退「本级自己」（他的上一节点的补提交状态），不能把下级（组长）的补提交一起抹掉；
        #   ② 下级被上级**真正打回**（reject/unreview，含同账号兼任多角色时的打回）后重新提交 →
        #      该下级补提交状态重置（显示正常「已提交」），直到本级再次提交。
        if my and (my['submitted_at'] or ''):
            _my_at = my['submitted_at']
            # T-267i463（用户 2026-12-18 18:21）：本级（如部门文书）若被上级打回，打回之后开启新周期 ——
            #   只有**本轮周期内**（晚于本级最后一次提交/被打回）的下级打回才重置补提交；
            #   之前周期里的旧打回流水不再生效（避免仅打回内控组时把统筹的补提交也一起重置）。
            _my_rej = dbq("""SELECT MAX(created_at) AS t FROM weekly_report_flows
                              WHERE report_id=? AND action IN ('reject','unreview')""", (my['id'],))
            _my_cut = max(_my_at, ((_my_rej[0]['t'] if _my_rej else '') or ''))
            _late_rej = {}
            for _c in children:
                if not (_c['status'] in ('submitted', 'reviewed') and (_c.get('submitted_at') or '') > _my_at):
                    continue
                _rid = int(_c.get('report_id') or 0)
                if _rid and _rid not in _late_rej:
                    # T-267i462（用户 2026-12-18 18:15）：同账号可兼任多角色（部门文书兼组长），
                    #   打回流水 reviewer==报告人账号 也属真实打回 → 不按 reviewer 账号排除；
                    #   凡有 reject/unreview 流水即视为被打回（重提后重置补提交）。
                    _rr = dbq("""SELECT MAX(created_at) AS t FROM weekly_report_flows
                                  WHERE report_id=? AND action IN ('reject','unreview')""", (_rid,))
                    _late_rej[_rid] = ((_rr[0]['t'] if _rr else '') or '')
                if _rid and _late_rej.get(_rid) and _late_rej[_rid] > _my_cut:
                    continue          # 本轮周期内被真正打回后重新提交 → 重置补提交
                _c['late'] = 1
    reject = ''
    flows = []
    items = []
    if my:
        flows = [dict(r) for r in dbq('SELECT reviewer, action, comment, created_at FROM weekly_report_flows'
                                      ' WHERE report_id=? ORDER BY id DESC LIMIT 10', (my['id'],))]
        for _f in flows:
            _f['reviewer_label'] = _p_labels(_f.get('reviewer') or '')   # T-267i464：审核留痕显示 姓名（账号）
        rej = next((f for f in flows if f['action'] == 'reject'), None)
        reject = rej['comment'] if rej else ''
        # T-250d：已保存的快照行（含 src_card 跳转来源）随 info 下发，前端恢复表格
        items = [dict(r) for r in dbq('SELECT seq, category, board, item, progress, src_card, src_name, src_grp, src_label, src_chain, row_meta'
                                      ' FROM weekly_report_items WHERE report_id=? ORDER BY seq', (my['id'],))]
        _wk_items_with_board(items)     # T-267i223：组员编辑表格【看板】列
        _wk_backfill_src_label(items, my['username'])   # T-267i366：老数据补「组名-姓名」
        _wk_apply_ctx_chains(items, my['username'], {'username': my['username'],
                                                     'role_key': my.get('role_key') or '',
                                                     'level': int(my.get('level') or 0),
                                                     'node_id': int(my.get('node_id') or 0)})  # T-267i440
        if ctx and ctx['level'] == 1:
            _wk_items_with_dest(items, username, ctx.get('node_id') or 0)   # T-267i228：组员【去向】列
    # 仅组员视角需要【拉取】可用性（组长及以上走勾选集成，不做无谓查询）
    if ctx and ctx['level'] == 1:
        _pullable, _pull_reason = _wk_pull_state(username, week, ctx['role_key'])
    else:
        _pullable, _pull_reason = True, ''
    # T-267i227：组员视角下发**同周全部分片**（跨组拆分后的每份状态/内容），
    # 供编辑器合并展示：被某个组长打回时，只有该分片可编辑，其余置灰。
    parts = []
    if ctx and ctx['level'] == 1:
        for _r in dbq('''SELECT id, node_id, status, title, extras, submitted_at, updated_at
                          FROM weekly_reports WHERE week=? AND username=? AND level=1 ORDER BY id''',
                      (week, username)):
            _items = [dict(x) for x in dbq(
                'SELECT seq, category, board, item, progress, src_card, src_name, src_grp, src_label, src_chain, row_meta'
                ' FROM weekly_report_items WHERE report_id=? ORDER BY seq', (_r['id'],))]
            _wk_items_with_board(_items)
            for _it in _items:
                _it['src_chain'] = _wk_chain_load(_it.get('src_chain'))   # T-267i402
                try:
                    _it['row_meta'] = json.loads(_it.get('row_meta') or '{}') or {}
                except Exception:
                    _it['row_meta'] = {}
                if _it['src_chain']:
                    _g2 = _wk_chain_group_of_item(_it.get('src_card'))
                    for _n2 in _it['src_chain']:
                        if not _n2.get('group'):
                            _n2['group'] = _g2
            _wk_items_with_dest(_items, username, _r['node_id'])   # T-267i228：组员【去向】列（按分片节点回退）
            _wk_apply_ctx_chains(_items, username, {'username': username, 'role_key': 'member',
                                                    'level': 1, 'node_id': int(_r['node_id'] or 0)})  # T-267i440
            parts.append({'id': _r['id'], 'node_id': _r['node_id'],
                          'node_name': _wk_node_name(_r['node_id']),
                          'status': _r['status'], 'title': _r['title'],
                          'extras': _r['extras'] or '', 'items': _items,
                          'updated_at': _r['updated_at'] or ''})
    # T-267i445：本周该层级已有「已提交/已审核/已归档/打回」记录（含其他分片）→ 撰写界面默认锁定，
    #   只有从周报历史点打回/草稿【编辑】进入才解锁。
    _lv_me = int((ctx or {}).get('level') or 0)
    _week_locked = bool(_lv_me and dbq(
        "SELECT 1 AS hit FROM weekly_reports WHERE week=? AND username=? AND level=? "
        "AND status IN ('submitted','reviewed','archived','rejected') LIMIT 1", (week, username, _lv_me)))
    return {'week': week, 'ctx': ctx, 'my': my, 'children': children, 'unlocked': unlocked,
            'chain_pend': chain_pend, 'reject': reject, 'flows': flows, 'items': items,
            'parts': parts,
            'week_archived': _wk_week_archived(week),
            'week_locked': _week_locked,
            # T-267i162：组员【拉取】按钮可用性（无板块负责/当周无事项 → 置灰）
            'pullable': _pullable, 'pull_reason': _pull_reason,
            'today': _date.today().isoformat()}


@app.get('/api/weekly/my_groups')
def weekly_my_groups(week: str = '', role: str = '', username: str = Depends(require_auth)):
    """T-267i261：组员页「我的小组」清单（勾选后按组拉取）。"""
    week = _wk_norm_week(week or _wk_default_week())
    ctx = _weekly_context(username, role)
    if not ctx:
        return {'week': week, 'groups': []}
    return {'week': week, 'groups': _wk_member_group_options(username, week)}


def _wk_cards_reported_by_children(username, ctx, week):
    """下级本周**已汇报**的事项卡片集合（拉取时排除，统一交给【集成下级】取回）—— T-267i425。

    治本点：拉取按「板块」取（该板块下全部事项）、集成按「人」取（整份下级周报），
    两条口径的**范围天然重叠** —— 例如「我负责的板块」里由组员负责的事项：
    组员在自己的周报里报一次，我再从板块里拉一次 → 两行一模一样。
    规则改为：**下级已汇报的事项只从集成走**（来源=下级、链条完整），拉取只兜底下级没报的。
    """
    out = set()
    if not ctx or int(ctx.get('level') or 0) <= 1:
        return out                       # 组员没有下级，无需排除
    try:
        kids = _wk_children(username, ctx, week)
    except Exception:
        return out
    for c in kids or []:
        if not c.get('is_chain'):
            continue
        if (c.get('status') or '') not in ('submitted', 'reviewed', 'archived'):
            continue
        rep = (_wk_report_of_level(week, c['account'], int(c.get('level') or 1), int(c.get('node_id') or 0))
               or _wk_report_of(week, c['account']))
        if not rep:
            continue
        for it in dbq('SELECT src_card FROM weekly_report_items WHERE report_id=?', (rep['id'],)):
            for cid in str(it['src_card'] or '').replace('；', ';').split(';'):
                cid = cid.strip()
                if cid:
                    out.add(cid)
    return out


@app.get('/api/weekly/pull')
def weekly_pull(week: str = '', scope: str = '', role: str = '', groups: str = '',
                username: str = Depends(require_auth)):
    """组员按周拉取**本人负责的板块**下全部事项 ∪ **本人负责的事项** → **快照副本**
    （与 cards 零关联，不回写）。

    T-267i154（2026-12-04 用户口径，取代 T-260 的事项负责人口径）：
      · 板块负责人口径：board_columns.owner 含本人（账号/姓名双口径都能命中）；
      · 命中板块下的**全部事项**拉取，不再按事项负责人过滤
        （事项负责人不受「与看板负责人同组」限制，本函数也不看 cards.owner）；
      · 本人不是任何板块负责人 → 返回空 rows；
      · 板块负责人须与看板负责人属于同一小组 —— 与 create/update 板块共用
        _column_owner_group_error 判定（存量跨组配置视为无效，不参与拉取）。
      · 参与人（cc）仍不进周报；封存看板不拉取。
      · T-267i220：组员阶段并入**本人负责的事项**（跨板块/跨看板），
        板块负责人没覆盖到的个人事项不再漏拉。
    scope：'board' = 追加拉取（按已保存 src_card 去重）；其他 = 覆盖拉取。
    """
    week = _wk_norm_week(week or _wk_default_week())
    scope = (scope or '').strip().lower()
    if scope not in ('owner', 'board'):
        scope = ''
    nm = _wk_member_name(username)
    # T-267i214：拉取范围**按角色**（组员排除自己是看板负责人的看板；组长只拉自己负责的看板）
    _ctx = _weekly_context(username, role)
    _rk = _ctx['role_key'] if _ctx else ''
    # ① 本人负责的板块 ∪ 本人负责的事项（T-267i220：跨板块事项不再漏拉）
    mine_cols, rows = _wk_pull_card_rows(username, week, _rk)
    if not mine_cols and not rows:
        # T-267i214：按角色的空结果说明（组员/组长范围不同，避免误导）
        if _rk == 'group_leader':
            _note = '您不是任何**板块**负责人 —— 组长及以上只拉本人直接负责的板块（不再整看板拉一遍，避免与集成重复）'
        elif _rk == 'member':
            _note = '本人负责的板块均挂在自己负责的看板下，请在流程条切到组长视角拉取'
        else:
            _note = ('您不是任何板块的负责人（或板块负责人与看板负责人不属于同一小组），'
                     '没有可拉取的事项')
        return {'week': week, 'rows': [], 'snapshot': True, 'is_column_owner': False, 'empty_groups': [],
                'reason': 'leader_no_board' if _rk == 'group_leader' else 'no_column',
                'note': _note}
    # ② 事项行已由 _wk_pull_card_rows 取回（板块全部事项 + 本人负责的事项）
    colinfo = {(c['board_id'], c['column_id']): c for c in mine_cols}
    # 本人负责的事项可能挂在**别人负责的板块**下 → 补查板块元信息（分类/板块名/看板名）
    for _pair in {(r['board_id'], r['column_id']) for r in rows} - set(colinfo):
        _c = dbq('''SELECT bc.board_id AS board_id, bc.column_id AS column_id,
                           bc.column_name AS column_name, bc.owner AS col_owner,
                           bc.category AS category, b.board_name AS board_name,
                           b.archived AS archived
                    FROM board_columns bc JOIN boards b ON b.board_id=bc.board_id
                    WHERE bc.board_id=? AND bc.column_id=?''', _pair)
        if _c:
            colinfo[_pair] = dict(_c[0])
    out, seen = [], set()
    _dest_map = _wk_dest_by_board({r['board_id'] for r in rows}, username)   # T-267i228：组员【去向】
    _dest_fb = ''
    if _ctx:
        _e = _wk_reviewer_edge('member', int(_ctx.get('node_id') or 0))
        _fnm0 = ((_e or {}).get('name') or '').strip()
        _fgrp0 = _wk_node_name(int((_ctx or {}).get('node_id') or 0))
        _dest_fb = ('%s-%s' % (_fgrp0, _fnm0)) if (_fgrp0 and _fnm0) else _fnm0
    for r in rows:
        if r['card_id'] in seen:
            continue
        seen.add(r['card_id'])
        ci = colinfo.get((r['board_id'], r['column_id']))
        if not ci:
            continue
        pr = dbq('SELECT content FROM card_week_progress WHERE card_id=? AND week=?', (r['card_id'], week))
        # T-267i357：来源展示统一「组名-姓名」（组 = 该行归属的小组）
        _rnid = _wk_row_target_node(r, username, int((_ctx or {}).get('node_id') or 0))
        _rgrp = _wk_node_name(_rnid) if _rnid else ''
        # T-267i401（用户 2026-12-14）：**来源 = 事项负责人（原始提交来源）**，
        #   不能写成本人 —— 组员是起始节点、文书是中间角色，都不得改变来源；
        #   组长直接拉取自己的板块时，同样保留事项负责人（集成才迭代为下级提交人）。
        _srcs = []
        for _x in _people_split(r.get('owner') or ''):     # T-267i430：账号 → 姓名（来源展示）
            _x = _p_names(_x)
            if _x and _x not in _srcs:
                _srcs.append(_x)
        _src_nm = ';'.join(_srcs) if _srcs else nm
        out.append({'category': ci['category'] or '其他重点工作', 'board': ci['column_name'],
                    'column_name': ci['column_name'], 'board_name': ci['board_name'], 'item': r['item'],
                    'progress': pr[0]['content'] if pr else '',
                    'src_card': r['card_id'],          # T-250d：来源 id 仅作跳转导航（快照仍零回写）
                    'dest': _dest_map.get(r['board_id'], '') or _dest_fb,   # T-267i228：去向（绑定小组组长）
                    'src_name': _src_nm,
                    # T-267i428：标签按 id 链算（组名←node_id，姓名←account）
                    'src_label': _wk_label_by_id(r['card_id'], _srcs, _rgrp),
                    # T-267i402：**继承已有来源链**（同一事项此前提交过的链），无则按负责人起链
                    'src_chain': (_wk_chain_for_ctx(r['card_id'], username, _ctx)
                                  or _wk_chain_ensure_owner(
                                      _wk_chain_of_card(r['card_id'], _srcs, _rgrp,
                                                        int((_ctx or {}).get('level') or 0),
                                                        int((_ctx or {}).get('node_id') or 0)),
                                      r['card_id'], _rgrp))})   # T-267i440：完整责任链按当前角色节点裁剪
    # T-267i261（用户 2026-12-09）：按勾选小组拉取 —— 只保留事项归属在该组的分片；
    #   勾选但当周无事项的小组 → empty_groups（前端提示「该组当周无汇报事项」）。
    # T-267i431（用户 2026-12-17）：**打回的周报已锁定小组** → 重新拉取/追加拉取仅限该小组：
    #   前端编辑打回件时按锁定小组传 groups=<node_id>；此处不再限定 member 角色
    #   （组长及以上同样生效，避免把其他小组的板块事项再拉一遍）。
    _empty_groups, _empty_gids = [], []
    if (groups or '').strip():
        _req_gids = [int(x) for x in groups.split(',') if x.strip().isdigit()]
        _gids = _wk_scope_node_ids(_req_gids)
        if _gids:
            _kept, _hit = [], set()
            for _r in out:
                _nid = _wk_row_target_node(_r, username, int((_ctx or {}).get('node_id') or 0))
                if _nid in _gids:
                    _kept.append(_r)
                    _hit.add(_nid)
            _empty_gids = [g for g in _req_gids if not (_wk_scope_node_ids([g]) & _hit)]
            _empty_groups = [_wk_node_name(g) for g in _empty_gids]
            out = _kept
    # T-267i104：**追加拉取（scope=board）按已保存的事项 ID 过滤**
    #   合并行会把被合并的多个事项 ID 存在同一行 src_card（';' 分隔）→ 必须拆开比对，
    #   否则同一事项会被再次追加（用户 2026-12-03 需求）。
    #   · scope='owner'（拉取事项，覆盖语义）不过滤 —— 用户剔除后要能重新拉全量；
    #   · 覆盖单个 ID / 多个 ID 合并 / 合并后新增事项三种场景：新增的卡不在集合内 → 正常拉取。
    if scope == 'board' and out:
        _used = set()
        for _r in dbq('SELECT wri.src_card AS src_card FROM weekly_report_items wri'
                      ' JOIN weekly_reports wr ON wr.id=wri.report_id'
                      ' WHERE wr.username=? AND wr.week=?', (username, week)):
            for _cid in (_r['src_card'] or '').replace('；', ';').split(';'):
                _cid = _cid.strip()
                if _cid:
                    _used.add(_cid)
        if _used:
            _before = len(out)
            out = [x for x in out if (x.get('src_card') or '') not in _used]
            _skipped = _before - len(out)
    # T-267i335（用户 2026-12-11）：拉取输出**带子事项层级** —— 父事项原文 + 换行 + 全角序号子项：
    #   父事项
    #   （1）子事项1
    #   （2）子事项2
    #   无子事项的行保持原格式；顺序与目录一致（个人置顶优先，其余按创建时间倒序）。
    _pids = [x['src_card'] for x in out if x.get('src_card')]
    if _pids:
        _marks = ','.join('?' * len(_pids))
        _subs = {}
        for _s in dbq('SELECT parent_id, card_id, card_name, pinned, created FROM cards'
                      ' WHERE parent_id IN (%s) AND deleted=0' % _marks, tuple(_pids)):
            _subs.setdefault(_s['parent_id'], []).append(dict(_s))
        # T-267i337（用户 2026-12-11「每周进展同步不完整」）：父/子各自带上**自己当周进展**，
        #   否则「事项标题。进展」只在最后一行拼接，看起来只有最后一个子项有进展。
        _all_ids = list(_pids) + [s['card_id'] for _l in _subs.values() for s in _l]
        _wk_prog = {}
        if _all_ids:
            _mk2 = ','.join('?' * len(_all_ids))
            for _p in dbq('SELECT card_id, content FROM card_week_progress'
                          ' WHERE week=? AND card_id IN (%s)' % _mk2, tuple([week] + _all_ids)):
                _wk_prog[_p['card_id']] = (_p['content'] or '').strip()

        # T-267i338（用户 2026-12-11「标题与内容要换行、子事项整体缩进」）——按公文排版口径：
        #   · 父事项标题顶格独占一行，当周进展另起一行、首行缩进 2 个全角字符；
        #   · 子事项序号行整体缩进 2 字符（「（1）」），其进展再缩进 2 字符（合计 4 字符）；
        #   · 无进展只出标题行，不补空行。
        _IND = '　　'   # 两个全角空格 = 公文首行缩进 2 字符

        def _wk_block(name, prog, lead):
            nm = (name or '').strip()
            if not prog:
                return lead + nm
            _plines = [x.strip() for x in prog.split('\n')]
            _body = '\n'.join((lead + _IND + x) if x else '' for x in _plines)
            return lead + nm + '\n' + _body
        for _x in out:
            _lst = _subs.get(_x.get('src_card') or '')
            if not _lst:
                continue
            _lst.sort(key=lambda s: (0 if s.get('pinned') else 1, -_ts(s.get('created')), s['card_id']))
            _blocks = [_wk_block(_x.get('item'), (_x.get('progress') or '').strip(), '')]
            for _i, _s in enumerate(_lst):
                _blocks.append(_wk_block('（%d）%s' % (_i + 1, (_s.get('card_name') or '').strip()),
                                         _wk_prog.get(_s['card_id'], ''), _IND))
            _x['item'] = '\n'.join(_blocks)
            _x['progress'] = ''   # 进展已并入各块，避免「完成情况」再拼一次到末行
    out.sort(key=lambda x: (x['category'], x['board'], x['item']))
    # T-267i425（用户 2026-12-14 18:27「去重治标不治本，你要找出原因」）：
    #   **根因**：拉取口径（按板块取该板块下全部事项）与集成口径（按下级取整份下级周报）**范围天然重叠**，
    #   重叠部分（如「我负责的板块」里由组员负责的事项）会被两边各收一份 → 两条一模一样的行。
    #   **治本**：拉取时**排除下级本周已汇报过的事项** —— 这部分交给【集成下级】取回（来源=下级、链条完整），
    #   拉取只兜底「下级没报的」；并把跳过的条数回给前端提示，避免用户以为漏拉。
    _kids_cards = _wk_cards_reported_by_children(username, _ctx, week)
    _deferred = 0
    if _kids_cards and out:
        _before_out = len(out)
        out = [x for x in out if (x.get('src_card') or '') not in _kids_cards]
        _deferred = _before_out - len(out)
    # T-267i434（用户 2026-12-17 16:50「这个提示不知所谓，明明有集成到事项」）：
    #   empty_groups 只说「该组无可拉取事项」，不能写成「当周无汇报事项」——
    #   组里可能明明有事项（只是由下级汇报/集成进来的，不在本人负责的板块下）。
    #   这里按「该组当周是否有下级已汇报的事项」给出准确原因，前端优先用 empty_group_notes。
    _empty_notes = []
    if _empty_gids and _rk != 'member':
        _rep_nodes = set()
        try:
            for _c in (_wk_children(username, _ctx, week) if _ctx else []):
                if not _c.get('is_chain') or (_c.get('status') or '') not in ('submitted', 'reviewed', 'archived'):
                    continue
                _rep = (_wk_report_of_level(week, _c['account'], int(_c.get('level') or 1),
                                            int(_c.get('node_id') or 0))
                        or _wk_report_of(week, _c['account']))
                if not _rep:
                    continue
                for _it in dbq('SELECT src_card FROM weekly_report_items WHERE report_id=?', (_rep['id'],)):
                    for _cid in str(_it['src_card'] or '').replace('；', ';').split(';'):
                        _cid = _cid.strip()
                        if not _cid:
                            continue
                        _cr = dbq('SELECT board_id, column_id FROM cards WHERE card_id=?', (_cid,))
                        if _cr:
                            _n = _wk_row_group_node(_cr[0]['board_id'], _cr[0]['column_id'], _cid, username)
                            if _n:
                                _rep_nodes.add(int(_n))
        except Exception:
            _rep_nodes = set()
        for _g in _empty_gids:
            _nm = _wk_node_name(_g)
            if _g in _rep_nodes:
                _empty_notes.append('【%s】无可拉取事项：该组当周事项已由下级汇报，请用【集成】取回' % _nm)
            else:
                _empty_notes.append('【%s】无可拉取事项（您负责的板块下当周没有该组事项）' % _nm)
    return {'week': week, 'rows': out, 'snapshot': True, 'is_column_owner': True,
            'empty_groups': _empty_groups,
            'empty_group_notes': _empty_notes,
            'deferred': _deferred,
            'note': '按您负责的板块拉取当周事项'}


@app.get('/api/weekly/assemble')
def weekly_assemble(week: str = '', accounts: str = '', role: str = '', groups: str = '',
                    username: str = Depends(require_auth)):
    """T-250o：上级集成——把链上下级**已审核**的周报行拼接排序（按类别→来源人→板块→事项），
    每行标注 src_name（来源人），供上级在填报表格中增删改后作为本级周报保存/提交。
    T-250o2（用户口径）：仅手动触发；accounts=逗号分隔勾选名单（前端仅✅已审核可勾选）——
    为空则返回空 rows（不默认执行）；只读汇聚，不改下级周报本体。"""
    week = _wk_norm_week(week or _wk_default_week())
    if _wk_week_archived(week):
        raise HTTPException(409, '该周周报已归档，仅可查看，不能集成')
    ctx = _weekly_context(username, role)
    if not ctx:
        raise HTTPException(403, '您还没有被分配到部门或小组，不能集成')
    if ctx['level'] < 2:
        raise HTTPException(403, '只有组长及以上可以集成下级周报')
    # T-267i278（用户 2026-12-10「只集成了 szx 的，其他的没集成；一个用户下挂两个看板时要全部集成」）：
    #   **集成下级周报 = 整份取回**，不再按「本组看板」过滤 —— 下级周报可能跨多个看板/小组，
    #   组长汇总时应全部拿到；原 T-267i213/i252 的看板范围过滤只适用于**拉取**，不适用于集成。
    _board_scope = None
    children = _wk_children(username, ctx, week)
    chain = [c for c in children if c['is_chain']]
    # T-267i433（用户 2026-12-17）：**打回锁定小组** → 集成下级也只取该小组（前端编辑打回件时传 groups=<node_id>）；
    #   下级按分片节点收窄、行再按归属小组过滤（部门/中心节点自动展开到后代小组）。
    _gids = _wk_scope_node_ids([x for x in (groups or '').split(',') if x.strip().isdigit()])

    def _wk_rep_at(acc, lv, g):
        """精确取「该成员在该节点」的分片（不用 _wk_pick_level_row 的常规组回退，避免串到主组）"""
        rr = dbq("""SELECT * FROM weekly_reports WHERE week=? AND username=? AND level=? AND node_id=?
                    ORDER BY CASE WHEN status IN ('submitted','reviewed','archived') THEN 0 WHEN status='rejected' THEN 1 ELSE 2 END,
                             id DESC LIMIT 1""", (week, acc, int(lv), int(g)))
        return dict(rr[0]) if rr else None

    if _gids:
        # T-267i437：跨组兼职者 children.node_id 可能指向主组（如施志娴=内控组），
        #   但只要他在锁定小组下有分片报告（统筹2 第44周），就属于本组可集成的人 —— 不能只看 node_id
        _keep = []
        for c in chain:
            _lv1 = int(c.get('level') or 1)
            _rp, _gn = None, 0
            for _g in sorted(_gids):
                _rp = _wk_rep_at(c['account'], _lv1, _g)
                if _rp:
                    _gn = int(_g)
                    break
            if _rp:          # 锁定小组里有他的分片 → 以该分片的状态/节点为准（跨组兼职者）
                c['status'] = _rp['status']
                c['node_id'] = int(_rp['node_id'] or _gn)
                c['node_name'] = _wk_node_name(c['node_id']) or c.get('node_name') or ''
                _keep.append(c)
            elif int(c.get('node_id') or 0) in _gids:
                _keep.append(c)
        chain = _keep
    done = [c for c in chain if c['status'] in ('reviewed', 'archived')]
    want = {a.strip() for a in (accounts or '').split(',') if a.strip()}
    if want:
        done = [c for c in done if c['account'] in want]
    pend = [c['name'] for c in chain if not c.get('no_items')
            and c['status'] not in ('submitted', 'reviewed', 'archived')]
    order = _col_category_order()   # T-267i395：顺序取维度配置（类别字典顺序）
    rows, sources = [], []
    _skip_scope = 0      # T-267i277：因「不在本人看板范围」被排除的行数
    _skip_idle = 0       # 因「闲置看板」被排除的行数
    for c in sorted(done, key=lambda x: x['name']):
        # T-267i401：按**该下级这份分片**（层级+节点）取报告 —— 原来只按账号取第一份，
        #   跨组兼职者会把别组的报告集成进来（来源链路因此串组）。
        # T-267i437：锁定小组时优先取该小组的分片（跨组兼职者 children.node_id 可能是主组）
        rep = None
        if _gids:
            for _g in sorted(_gids):
                rep = _wk_rep_at(c['account'], int(c.get('level') or 1), _g)
                if rep:
                    break
        if not rep:
            rep = (_wk_report_of_level(week, c['account'], int(c.get('level') or 1),
                                       int(c.get('node_id') or 0))
                   or _wk_report_of(week, c['account']))
        if not rep:
            continue
        n = 0
        _items = [dict(x) for x in dbq('SELECT category, board, item, progress, src_card, src_name, src_chain'
                                       ' FROM weekly_report_items WHERE report_id=? ORDER BY seq',
                                       (rep['id'],))]
        _bn_map = _wk_board_name_map([x.get('src_card') for x in _items])
        for r in _items:
            # T-267i274（用户 2026-12-09）：**闲置看板（未绑定小组）的事项不进集成** —— 无处送审。
            _bids_all = set()
            for _cid in [x.strip() for x in (r['src_card'] or '').split(';') if x.strip()]:
                _cr = dbq('SELECT board_id FROM cards WHERE card_id=?', (_cid,))
                if _cr:
                    _bids_all.add(_cr[0]['board_id'])
            if _bids_all and all(_wk_board_idle(b) for b in _bids_all):
                _skip_idle += 1
                continue
            # T-267i433：打回锁定小组 → 只保留归属在该节点（或其下级小组）的行
            if _gids:
                _rnid = _wk_row_target_node(r, username, int(rep.get('node_id') or 0))
                if _rnid not in _gids:
                    _skip_scope += 1
                    continue
            # T-267i278：不再按看板范围过滤（见上），保留 _skip_scope 计数为 0 兼容前端
            # T-267i402（用户 2026-12-14）：**来源链原样继承** —— 下级行已有的全部节点
            #   （含先后与 prev 关系）一并带入，不覆盖、不合并；链尾不是该下级时补一个节点
            #   （旧数据只有单节点链的情况）。
            # 组名取**实际取用的这份报告**所属节点（跨组兼职时 children 的节点可能不是这份报告）
            _grp_row = _wk_node_name(int(rep['node_id'] or 0)) or (c.get('node_name') or '')
            # T-267i440：优先用「完整责任链按当前角色节点裁剪」（与呈现一致，不依赖各份报告存了什么）
            _card0 = next((x.strip() for x in str(r.get('src_card') or '').replace('；', ';').split(';') if x.strip()), '')
            _chain = _wk_chain_for_ctx(_card0, username, ctx) if _card0 else None
            if not _chain:
                _chain = _wk_chain_load(r.get('src_chain'))
                if not _chain:
                    _chain = _wk_chain_from_names(
                        [x for x in str(r['src_name'] or '').replace('；', ';').split(';') if x.strip()],
                        _grp_row)
                # 老节点缺组名 → 用事项归属小组补（展示口径）
                for _n in _chain:
                    if not _n.get('group'):
                        _n['group'] = _grp_row
                if (not _chain) or (_chain[-1].get('name') != c['name']):
                    _chain = _wk_chain_append(_chain, c['account'], c.get('role_key') or '', _grp_row)
                _chain = _wk_chain_ensure_owner(_chain, r['src_card'], _grp_row)
            _tail = (_chain[-1].get('name') if _chain else '') or (r['src_name'] or c['name'])
            rows.append({'category': r['category'] or COLUMN_CATEGORY_DEFAULT, 'board': r['board'],
                         'item': r['item'], 'progress': r['progress'],
                         'src_card': r['src_card'] or '', 'src_name': _tail,
                         'src_label': _wk_label_by_id(r['src_card'] or '', [_tail], _grp_row),   # T-267i428：id 链
                         'src_chain': _chain,
                         'board_name': _wk_join_board_names(r['src_card'], _bn_map)})
            n += 1
        sources.append({'account': c['account'], 'name': c['name'], 'status': c['status'], 'rows': n})
    if ctx['role_key'] == 'group_leader':
        # T-267i230（用户 2026-12-08）：组长页集成后**默认排序 = 看板 → 板块 → 来源**
        #   （与前端 _wkSortByBoardSrc 同口径；无看板行排本类别末尾，同键再按事项名稳定排序）
        rows.sort(key=lambda x: (order.get(x['category'], 9), 0 if (x.get('board_name') or '') else 1,
                                 x.get('board_name') or '', x['board'], x['src_name'], x['item']))
    else:
        rows.sort(key=lambda x: (order.get(x['category'], 9), x['board'], x['item'], x['src_name']))
    return {'week': week, 'rows': rows, 'sources': sources, 'pend': pend,
            'skipped': {'scope': _skip_scope, 'idle': _skip_idle},
            'note': '已按类别与来源人排序拼接到编辑表格，可增删改后保存/提交为本级周报'}


@app.get('/api/weekly/link_cards')
def weekly_link_cards(names: str = '', role: str = '', week: str = '', mine: int = 0,
                      cat: str = '', groups: str = '', username: str = Depends(require_auth)):
    """T-250v：事项链接勾选候选——按来源人锁定范围（owner 与来源姓名有交集的事项）。
    板块树由前端分组。

    T-267i10（2026-12-02 用户口径）：候选按**周报链角色**严格过滤负责人范围（负责人 =
    cards.owner，账号/姓名分号分隔均可命中）——
      · 组员   → 仅本人负责的事项；
      · 组长   → 本人 + 本组组员负责的事项；
      · 部门长/文书 → 本人 + 本部门架构（子树）成员负责的事项；
      · 中心文书/总经理/中心负责人 → 本人 + 本中心架构（子树）成员负责的事项。
    均包含负责人在**其他架构看板**上的事项（跨架构不设限，过滤只看负责人归属）。
    无链岗位任命者回退「仅本人负责」；负责人为空的事项不在任何人的范围内 → 不可选。
    T-267i154（2026-12-04）：本人作为**有效板块负责人**的板块下全部事项也进候选
    （与 /api/weekly/pull 同源 —— 拉得到就必须手工选得到）；事项负责人口径保留，
    「与看板负责人同组」只约束板块负责人，不约束事项负责人。
    T-267i5d 保留：week_no 周数过滤（含当前周才展示，week_no 为空排除）。
    T-267i177（2026-12-07 用户口径）：新增 mine=1 —— 只返回「本人是板块负责人」的板块下
    全部事项（与拉取同源）；前端弹窗的【我负责的板块】开关默认勾选，mine_cols 回传负责板块数
    以便本无负责板块的用户自动关掉该开关。
    实现：boards=None 跳过看板/板块/身份三重可见性过滤（owner 口径与工作台可见无关），
    仅保留封存板块剔除；组长范围只取本组节点（组无子节点）。

    T-267i247（2026-12-09 用户口径）：**类别限制** —— 传 cat 时只返回「板块类别 == cat」的事项
    （周报行按类别分栏，链接候选不能跨类别串台）；未传则不限制。"""
    wk = (week or '').strip()
    # T-267i435（用户 2026-12-17 16:57）：打回锁定小组 → 事项链接候选同样只保留该组事项
    _gids = _wk_scope_node_ids([x for x in (groups or '').split(',') if x.strip().isdigit()])
    ctx = _weekly_context(username, role)
    people = {username, _account_member_name(username)}
    if ctx:
        rk, nid = ctx['role_key'], ctx['node_id']
        if rk == 'group_leader':
            nodes = {nid}
        elif rk in ('dept_clerk', 'dept_head', 'center_clerk'):
            nodes = _org_node_descendants(nid) | {nid}
        else:                                   # member 及未知岗位 → 仅本人
            nodes = set()
        if nodes:
            nlist = list(nodes)
            marks = ','.join('?' * len(nlist))
            for r in dbq(f'''SELECT m.account AS account FROM org_appointments a
                             JOIN team_members m ON m.id=a.member_id
                             WHERE a.node_id IN ({marks}) AND a.role_key IN
                             ('member','group_leader','dept_clerk','dept_head','center_clerk')''', nlist):
                people.add(r['account'])
            for r in _wk_bound_accounts([x['name'] for x in
                                         dbq(f'SELECT name FROM org_nodes WHERE id IN ({marks})', nlist)]):
                people.add(r['account'])
    accs = list(people)
    if accs:                                    # 负责人姓名并入（owner 字段存账号或姓名）
        marks2 = ','.join('?' * len(accs))
        for r in dbq(f'SELECT account, name FROM team_members WHERE account IN ({marks2})', accs):
            if r['name']:
                people.add(r['name'])
    rows = _filter_cards_for_user(username, None, None, level='top', week=wk)[0]
    # T-267i154：本人作为**有效板块负责人**的板块下全部事项也进候选 ——
    # 与 /api/weekly/pull 的拉取范围同源（拉得到就必须手工选得到）。
    own_cols = {(c['board_id'], c['column_id']) for c in _wk_pull_scope_columns(username, role)}
    want = {n.strip() for n in (names or '').replace('；', ';').split(';') if n.strip()}
    _dest_map = _wk_dest_by_board({r.get('board_id') for r in rows}, username)   # T-267i228：去向
    _dest_fb = ''
    if ctx:
        _e = _wk_reviewer_edge('member', int(ctx.get('node_id') or 0))
        _fnm0 = ((_e or {}).get('name') or '').strip()
        _fgrp0 = _wk_node_name(int((ctx or {}).get('node_id') or 0))
        _dest_fb = ('%s-%s' % (_fgrp0, _fnm0)) if (_fgrp0 and _fnm0) else _fnm0
    _grp_name_cache = {}
    _grp_node_cache = {}
    # T-267i438（用户 2026-12-18 15:08）：板块负责人（列表里「板块名 后面追加 负责人 姓名（账号）」）
    _col_owner_map = {}
    for _bc in dbq('SELECT board_id, column_id, owner FROM board_columns'):
        _col_owner_map[(_bc['board_id'] or '', _bc['column_id'] or '')] = _bc['owner'] or ''
    # T-267i374：组长 → 本组看板集合（None 表示不适用该规则）
    _grp_boards = None
    if ctx and ctx['role_key'] == 'group_leader':
        # T-267i377（用户 2026-12-11「为何没有统筹2组的事项」）：组长可能带**多个小组**，
        #   审批范围 = 其全部组长节点的看板并集（只取当前节点会漏掉别的小组）。
        _grp_boards = set()
        _nids_lead = [int(r.get('node_id') or 0) for r in (ctx.get('my_roles') or [])
                      if r.get('role_key') == 'group_leader' and int(r.get('node_id') or 0)]
        if not _nids_lead:
            _nids_lead = [int(ctx.get('node_id') or 0)]
        _wgids = set()
        for _nid in _nids_lead:
            _wgrow = dbq('SELECT wg_id FROM org_nodes WHERE id=?', (_nid,))
            if _wgrow and _wgrow[0]['wg_id']:
                _wgids.add(_wgrow[0]['wg_id'])
        for _wg in _wgids:
            _brow = dbq('SELECT boards FROM workgroups WHERE id=?', (_wg,))
            if _brow and _brow[0]['boards']:
                _grp_boards |= {x.strip() for x in _brow[0]['boards'].split(',') if x.strip()}
    # T-267i247：类别限制 —— 板块类别映射（board_columns.category；未登记按默认「年度重点工作」）
    _cat_want = (cat or '').strip()
    _cat_map = {}
    if _cat_want:
        for _c in dbq('SELECT board_id, column_name, category FROM board_columns'):
            _cat_map[(_c['board_id'], _c['column_name'])] = (_c['category'] or '年度重点工作')
    out = []
    for r in rows:
        _category = _cat_map.get((r.get('board_id'), r.get('column_name')), '年度重点工作')
        if _cat_want and _category != _cat_want:
            continue                             # 类别不符 → 不进候选
        owners = {x.strip() for x in (r.get('owner') or '').replace('；', ';').replace(',', ';').split(';') if x.strip()}
        # T-267i377：**组长不做来源锁定** —— 组长的候选已经是「本组看板」范围，
        #   再按行来源人锁会让本组其他成员的事项选不到（用户 2026-12-11「为何没有统筹2组的事项」）。
        if want and _grp_boards is None and not (owners & want):
            continue                             # 来源锁定（T-250v，组员/文书保留）
        _in_my_col = (r.get('board_id'), r.get('column_id')) in own_cols
        # T-267i374（用户 2026-12-11「组长的范围要符合自身需要审批的范围」）：
        #   **组长**的可选范围 = 本组看板下的事项（按看板绑定小组判定，与提交分流/审批同源），
        #   不再按「负责人是不是本组成员」判定 —— 否则会漏掉本组看板里由别组人员负责的事项、
        #   又会混进本组成员挂在别组看板上的事项。
        if _grp_boards is not None:
            if (r.get('board_id') or '') not in _grp_boards and not _in_my_col:
                continue
        if mine:
            if not _in_my_col:
                continue                         # T-267i177：只看「我负责的板块」下的事项
        elif _grp_boards is None and not (owners & people) and not _in_my_col:
            continue                             # T-267i10：负责人超出角色作用域（含负责人为空）→ 不可选
        # T-267i375（用户 2026-12-11）：候选带「看板所属小组」—— 弹窗在顶级标题后显示（小组），不再显示计数
        _ck = r['card_id']
        if _ck not in _grp_name_cache:
            _nid_c = _wk_row_group_node(r.get('board_id') or '', r.get('column_id') or '', _ck, username)
            _grp_name_cache[_ck] = _wk_node_name(_nid_c) if _nid_c else ''   # T-267i381：事项→板块→看板
            _grp_node_cache[_ck] = int(_nid_c or 0)
        # T-267i435：打回锁定小组 → 候选仅限该组事项（取不到归属节点的也不进）
        if _gids and _grp_node_cache.get(_ck, 0) not in _gids:
            continue
        out.append({'card_id': r['card_id'], 'card_name': r['card_name'],
                    'group_name': _grp_name_cache.get(_ck, ''),
                    'node_name': _grp_name_cache.get(_ck, ''),      # T-267i436：小组字段（编辑表【小组】列按 id 链取）
                    'node_id': _grp_node_cache.get(_ck, 0),
                    'board_name': r.get('board_name') or '', 'column_name': r.get('column_name') or '',
                    'category': _category,            # T-267i247：板块类别（前端展示/校验用）
                    'dest': _wk_dest_of_card(r['card_id'], username) or _dest_fb,   # T-267i381：事项级去向
                    'owner': _p_names(r.get('owner') or ''),        # T-267i436：展示姓名（不再直接给账号）
                    'owner_label': _p_labels(r.get('owner') or ''), # T-267i436：人名（账号）
                    'column_owner': _p_names(_col_owner_map.get((r.get('board_id') or '', r.get('column_id') or ''), '')),
                    'column_owner_label': _p_labels(_col_owner_map.get((r.get('board_id') or '', r.get('column_id') or ''), '')),
                    'board_id': r.get('board_id') or '', 'column_id': r.get('column_id') or ''})
    _mine_cnt = len(own_cols)
    if _gids:      # T-267i435：锁定小组时，「我负责的板块」数量也只算该组（为 0 → 前端自动取消勾选）
        _mine_cnt = sum(1 for _b, _c in own_cols
                        if _wk_row_group_node(_b, _c, '', username) in _gids)
    return {'cards': out, 'scoped': bool(want), 'mine_cols': _mine_cnt, 'cat': _cat_want}


class SealToggleReq(BaseModel):
    sealed: int = 0


@app.post('/api/columns/{board_id}/{column_id}/seal')
async def toggle_column_seal(board_id: str, column_id: str, req: SealToggleReq,
                             username: str = Depends(require_writer), request: Request = None):
    """T-267i394（用户 2026-12-14）：板块编辑弹窗里的【结存】/【解封】切换。
    权限与结存弹窗同口径；解封 = 解除结存状态（板块下的「关闭」事项**保持关闭**，需逐个开启）。"""
    if not _can_seal_board(username, board_id):
        raise HTTPException(403, '仅该看板归属部门的架构负责人/管理员可以结存/解封板块')
    r = dbq('SELECT col_key, sealed FROM board_columns WHERE board_id=? AND column_id=?', (board_id, column_id))
    if not r:
        raise HTTPException(404, '板块不存在')
    to = 1 if req.sealed else 0
    if (r[0]['sealed'] or 0) != to:
        dbe('UPDATE board_columns SET sealed=? WHERE board_id=? AND column_id=?', (to, board_id, column_id))
        if to:
            _snap_lock_column(board_id, column_id, username, kind='sealed')
        else:
            _snap_unlock_column(board_id, column_id, username, kind='sealed')
    audit_log(username, client_ip(request), 'update', f'板块 {board_id}/{column_id}',
              '结存' if to else '解封', 'success')
    await ws_mgr.broadcast({'type': 'card_update', 'card_id': '*', 'by': username})
    return {'ok': True, 'sealed': to}


class CloseToggleReq(BaseModel):
    closed: int = 0


@app.post('/api/cards/{card_id}/close')
async def toggle_card_close(card_id: str, req: CloseToggleReq,
                            username: str = Depends(require_writer), request: Request = None):
    """T-267i394（用户 2026-12-14）：事项【关闭】/【开启】——
    关闭效果等同结存（冻结编辑/删除/新增子事项，固化小组/负责人/参与人）；
    **结存优先级更高**：板块结存时板块整体冻结，解封后已关闭的事项仍保持关闭，需逐个开启。"""
    cur = dbq('SELECT board_id, column_id, owner, closed FROM cards WHERE card_id=? AND deleted=0', (card_id,))
    if not cur:
        raise HTTPException(404, '卡片不存在或已删除')
    if _syn_write_denied(username, card_id=card_id):
        raise HTTPException(403, '综合看板追加人员仅可查看与评论')
    # 权限：事项负责人及以上（与状态变更同档）
    if not (is_admin(username) or username == SUPER_ADMIN
            or has_role(dbq, username, perm_chain(card_id=card_id), LV_CARD_OWNER)):
        raise HTTPException(403, '仅事项负责人可关闭/开启事项')
    # 结存优先：板块已结存 → 不允许在板块内改关闭态
    _sl = dbq('SELECT sealed FROM board_columns WHERE board_id=? AND column_id=?',
              (cur[0]['board_id'], cur[0]['column_id'] or ''))
    if _sl and (_sl[0]['sealed'] or 0):
        raise HTTPException(403, '该板块已结存（结存优于关闭），请先解封后再操作')
    to = 1 if req.closed else 0
    if (cur[0]['closed'] or 0) != to:
        dbe('UPDATE cards SET closed=?, closed_at=?, closed_by=? WHERE card_id=?',
            (to, time.strftime('%Y-%m-%d %H:%M:%S') if to else '', username if to else '', card_id))
        if to:
            _snap_lock_card(card_id, username, kind='closed')
        else:
            _snap_unlock_card(card_id, username, kind='closed')
    audit_log(username, client_ip(request), 'update', f'卡片 {card_id}',
              '关闭事项' if to else '开启事项', 'success')
    await ws_mgr.broadcast({'type': 'card_update', 'card_id': card_id, 'by': username}, exclude=username)
    return {'ok': True, 'closed': to}


@app.get('/api/weekly/groups')
def weekly_groups(username: str = Depends(require_auth)):
    """T-267i381：小组候选（node_type in group/special），供事项/板块绑定「所属小组」。"""
    rows = dbq("""SELECT id, name, node_type FROM org_nodes
                  WHERE IFNULL(deleted,0)=0 AND node_type IN ('group','special') ORDER BY name""")
    return {'groups': [{'id': r['id'], 'name': r['name'], 'node_type': r['node_type']} for r in rows]}


class NodeBindReq(BaseModel):
    node_id: int = 0


@app.post('/api/cards/{card_id}/node')
def set_card_node(card_id: str, req: NodeBindReq, username: str = Depends(require_writer), request: Request = None):
    """T-267i381：事项级小组绑定（最细颗粒度，优先于板块/看板）。"""
    check_card_access(card_id, username)
    if _syn_write_denied(username, card_id=card_id):
        raise HTTPException(403, '综合看板追加人员仅可查看与评论')
    if req.node_id:
        if not dbq('SELECT 1 FROM org_nodes WHERE id=? AND IFNULL(deleted,0)=0', (req.node_id,)):
            raise HTTPException(400, '小组不存在')
    dbe('UPDATE cards SET node_id=? WHERE card_id=?', (int(req.node_id or 0), card_id))
    audit_log(username, client_ip(request), 'update', '事项 %s' % card_id, '设置所属小组 node=%s' % req.node_id, 'success')
    return {'ok': True}


@app.get('/api/columns/{board_id}/{column_id}/node_info')
def get_column_node(board_id: str, column_id: str, username: str = Depends(require_auth)):
    r = dbq('SELECT node_id, snap_json FROM board_columns WHERE board_id=? AND column_id=?', (board_id, column_id))
    _nid = _wk_row_group_node(board_id, column_id, '', username) if r else 0
    return {'node_id': int((r[0]['node_id'] or 0) if r else 0),
            'group_node_id': int(_nid or 0), 'group_name': _wk_node_name(_nid) if _nid else '',
            'locked': bool(r[0]['snap_json']) if r else False}


@app.post('/api/columns/{board_id}/{column_id}/node')
def set_column_node(board_id: str, column_id: str, req: NodeBindReq, username: str = Depends(require_writer), request: Request = None):
    """T-267i381：板块级小组绑定（次优先）。"""
    if req.node_id:
        if not dbq('SELECT 1 FROM org_nodes WHERE id=? AND IFNULL(deleted,0)=0', (req.node_id,)):
            raise HTTPException(400, '小组不存在')
    n = dbe('UPDATE board_columns SET node_id=? WHERE board_id=? AND column_id=?',
            (int(req.node_id or 0), board_id, column_id)).rowcount
    if not n:
        raise HTTPException(404, '板块不存在')
    audit_log(username, client_ip(request), 'update', '板块 %s/%s' % (board_id, column_id),
              '设置所属小组 node=%s' % req.node_id, 'success')
    return {'ok': True}


@app.get('/api/weekly/card_owners')
def weekly_card_owners(ids: str = '', role: str = '', username: str = Depends(require_auth)):
    """T-267i7：链接卡负责人批量查询——来源自动回填的兜底。

    前端 _cardIdx 由 /api/cards 预载（分页可能漏卡）与行数据合并（无 owner）构建，
    两处都可能出现「链接已在、owner 缺失」→ 回填落空显示「—」。此处按 card_id 精确
    直查补齐（owner 为空或不存在的卡不返回，前端保持空来源）。"""
    out, grps, dests, roles, node_ids = {}, {}, {}, {}, {}
    _bids = set()
    _rows = {}
    for cid in {x.strip() for x in (ids or '').replace('；', ';').split(';') if x.strip()}:
        r = dbq('SELECT card_id, owner, board_id, column_id FROM cards WHERE card_id=? AND deleted=0', (cid,))
        if not r:
            continue
        _rows[cid] = dict(r[0])          # T-267i436：sqlite3.Row 无 .get，后续按 dict 取值
        if r[0]['board_id']:
            _bids.add(r[0]['board_id'])
        if r[0]['owner']:
            out[cid] = r[0]['owner']
            # T-267i368：顺带返回该卡所属小组名（来源显示「组名-姓名」用）
            _nid = _wk_row_group_node(r[0]['board_id'], r[0]['column_id'], cid,
                                      r[0]['owner'].split(';')[0].strip()) if r[0]['board_id'] else 0
            if _nid:
                grps[cid] = _wk_node_name(_nid)
                node_ids[cid] = int(_nid)          # T-267i427：小组也按 **node_id** 建链（名字仅用于显示）
            else:
                # T-267i379：owner 存的是**姓名**，先换成账号再查岗位
                _onm = r[0]['owner'].split(';')[0].strip()
                _oacc = (_onm if dbq('SELECT 1 FROM team_members WHERE account=?', (_onm,)) else
                         (dbq('SELECT account FROM team_members WHERE name=?', (_onm,))[0]['account']
                          if dbq('SELECT account FROM team_members WHERE name=?', (_onm,)) else ''))
                _rc = _wk_role_cn(_oacc)
                if _rc:
                    roles[cid] = _rc   # 不在小组架构内 → 岗位名兜底
    # T-267i369：顺带返回该卡的去向「组名-组长」（组员【去向】列手工行也要有）
    for cid in _rows:
        _d = _wk_dest_of_card(cid, username)   # T-267i381：事项级去向
        if _d:
            dests[cid] = _d
    # T-267i427（用户 2026-12-14 18:58「你应该是忽略了 id，直接按板块名才出错了吧」）：
    #   顺带返回卡片的 **看板/板块 id** —— 前端「同板块才能合并」必须按 id 判定，
    #   不能只比板块名（不同看板下可能有同名板块，改名/重复名都会误判）。
    cols = {cid: {'board_id': (_rows[cid] or {}).get('board_id') or '',
                  'column_id': (_rows[cid] or {}).get('column_id') or ''} for cid in _rows}
    # T-267i430: owners → 中文姓名（展示）；owner_accs → 账号（身份锚点）
    out_names = {cid: _p_names(v) for cid, v in out.items()}
    out_accs = {cid: _p_accs(v) for cid, v in out.items()}
    # T-267i436（用户 2026-12-17 17:04「来源链条不完整，分明是施志娴-贺凡成」）：
    #   手工加链接时继承该事项**已有的来源链**（只取本级以下报告），并把事项负责人补到链尾 ——
    #   例：卡片负责人=贺凡成、此前 施志娴 报过 → 链 = 施志娴 › 贺凡成（不再只剩贺凡成一人）。
    chains = {}
    try:
        _ctx = _weekly_context(username, role) if username else None
        _lv = int((_ctx or {}).get('level') or 0)
        _nid = int((_ctx or {}).get('node_id') or 0)
        for cid in _rows:
            _nms = [x.strip() for x in (out_names.get(cid) or '').replace('；', ';').split(';') if x.strip()]
            _accs = [x.strip() for x in (out_accs.get(cid) or '').split(';') if x.strip()]
            _grp = grps.get(cid, '')
            # T-267i440：完整责任链按当前角色节点裁剪（失败/无组织链 → 退回旧继承逻辑）
            _ch = _wk_chain_for_ctx(cid, username, _ctx)
            if _ch is None:
                _ch = _wk_chain_of_card(cid, _nms, _grp, _lv, _nid)
                _nm2acc = {_nm: (_accs[_i] if _i < len(_accs) else '') for _i, _nm in enumerate(_nms)}
                _have = {str(n.get('name') or '') for n in _ch}
                for _i, _nm in enumerate(_nms):
                    if _nm in _have:
                        continue
                    _ch.append({'name': _nm, 'account': (_accs[_i] if _i < len(_accs) else ''),
                                'role': '', 'at': '', 'group': _grp, 'prev': len(_ch) - 1})
                    _have.add(_nm)
                for _k, _n in enumerate(_ch):
                    if not _n.get('account') and _n.get('name') in _nm2acc:
                        _n['account'] = _nm2acc[_n['name']]
                    _n['prev'] = _k - 1
            chains[cid] = _ch
    except Exception:
        chains = {}
    return {'owners': out_names, 'owner_accs': out_accs, 'groups': grps, 'dest': dests, 'roles': roles, 'cols': cols,
            'node_ids': node_ids, 'chains': chains,
            'owner_labels': {cid: _p_labels(v) for cid, v in out.items()}}


def _wk_member_parts_state(week, username, level=1):
    """同周的全部分片行（含锁定状态）；level=1 组员分片，level=2 组长分片。"""
    return [dict(r) for r in dbq(
        'SELECT * FROM weekly_reports WHERE week=? AND username=? AND level=? ORDER BY id',
        (week, username, int(level or 1)))]


def _wk_save_member_split(week, username, ctx, req, request):
    """T-267i227：组员保存 —— 按「事项所属看板 → 绑定小组」拆成多份草稿。

    锁定分片（已提交/已审核/已归档）**不被覆盖**：前端已置灰，后端再兜底丢弃其行。
    """
    eff = _wk_validate_content(req.content)
    parts = _wk_split_by_node(eff, username, ctx['node_id'])
    exist = _wk_member_parts_state(week, username)
    locked = {int(r['node_id']) for r in exist
              if r['status'] in ('submitted', 'reviewed', 'archived')}
    parts = {n: rows for n, rows in parts.items() if n not in locked}
    keep, out_parts = [], []
    for nid, rows in parts.items():
        row = next((r for r in exist
                    if int(r['node_id']) == nid and r['status'] in ('draft', 'rejected')), None)
        if row:
            dbe('UPDATE weekly_reports SET extras=?, updated_at=? WHERE id=?',
                (req.extras or '', _wk_now(), row['id']))
            _wk_replace_items(row['id'], rows)
            keep.append(row['id'])
            out_parts.append({'id': row['id'], 'node_id': nid, 'status': row['status']})
        else:
            _ctx = dict(ctx)
            _ctx['node_id'] = nid
            rid = _wk_new_draft(week, username, _ctx)
            _wk_replace_items(rid, rows)
            dbe('UPDATE weekly_reports SET extras=?, updated_at=? WHERE id=?',
                (req.extras or '', _wk_now(), rid))
            keep.append(rid)
            out_parts.append({'id': rid, 'node_id': nid, 'status': 'draft'})
    # 本次未出现的可编辑分片 → 删除（用户已清空该部分）；锁定分片保留
    # T-267i266（用户 2026-12-09「预算组的打回不能跟着一起消失」）：
    #   只清理**本次内容涉及的小组**里的旧草稿/打回行 —— 编辑某个小组的分片时，
    #   其他小组的打回件不能因为"本次没出现"被删掉。
    _content_nodes = set(parts.keys())
    for r in exist:
        if (r['status'] in ('draft', 'rejected') and r['id'] not in keep
                and int(r['node_id'] or 0) in _content_nodes):
            dbe('DELETE FROM weekly_report_items WHERE report_id=?', (r['id'],))
            dbe('DELETE FROM weekly_reports WHERE id=?', (r['id'],))
    audit_log(username, client_ip(request), 'weekly_save', week,
              f'保存组员周报（{len(parts)} 个分片 / {len(eff)} 行）')
    return {'ok': True, 'report_id': keep[0] if keep else 0, 'status': 'draft',
            'parts': out_parts, 'locked': sorted(locked)}


def _wk_auto_approve_self(week, rid, username, role_key, node_id):
    """T-267i288（用户 2026-12-10「如果直接下级是自己，则审核默认通过」）：
    提交后若**审核人就是本人**（自己审自己），直接置为已审核并留痕，不再挂「待审核」。
    返回 True 表示已自动通过。"""
    edge = _wk_reviewer_edge(role_key, node_id)
    if not edge or (edge.get('account') or '') != username:
        return False
    dbe("UPDATE weekly_reports SET status='reviewed', updated_at=? WHERE id=?", (_wk_now(), rid))
    dbe('INSERT INTO weekly_report_flows (report_id, reviewer, action, comment) VALUES (?,?,?,?)',
        (rid, username, 'approve', '审核人为本人，系统自动通过'))
    return True


def _wk_leader_nodes(username):
    """该账号担任组长的小组节点列表（含专项组），按常规组优先排序。"""
    return [r['node_id'] for r in dbq(
        '''SELECT a.node_id AS node_id FROM org_appointments a
           JOIN org_nodes n ON n.id=a.node_id
           JOIN team_members m ON m.id=a.member_id
           WHERE m.account=? AND a.role_key='group_leader' AND IFNULL(n.deleted,0)=0
           ORDER BY CASE n.node_type WHEN 'group' THEN 0 WHEN 'special' THEN 1 ELSE 2 END, n.id''',
        (username,))]


def _wk_submit_leader_split(week, username, ctx, req, request):
    """T-267i287（用户 2026-12-10「一并提交却只有一个组提交了」）：组长兼任多个小组时，
    按小组拆分提交 —— 每行按「看板绑定小组」归位；不属于本人小组的行落回当前主组。

    与组员分片同构：每个小组一份组长周报，各自送审（部门文书按组审核）。
    """
    eff = _wk_validate_content(req.content)
    lead = _wk_leader_nodes(username) or [ctx['node_id']]
    primary = ctx['node_id'] if ctx['node_id'] in lead else lead[0]
    parts = {nid: [] for nid in lead}      # T-267i287：他带的每个小组都要有一份（无事项=空周报）
    for r in eff:
        nid = _wk_row_target_node(r, username, primary)
        if nid not in lead:
            nid = primary
        parts[nid].append(r)
    exist = _wk_member_parts_state(week, username, level=2)
    locked = {int(r['node_id']) for r in exist if r['status'] in ('submitted', 'reviewed', 'archived')}
    # T-267i444（用户 2026-12-18 15:47）：本次内容混有**已提交/已审核小组**时，不能静默丢弃该组直接提交其余 ——
    #   与组员拆分同口径：全部已提交 → 409「已提交：…」；部分已提交 → 409「可提交：… / 重复提交：…」，
    #   前端弹窗让用户选择返回修改或「仅提交未提交的小组」（only_unsubmitted=1）。
    _content_nodes = {n for n, rows in parts.items() if rows}
    _dup = _content_nodes & locked
    _pending_rows = [n for n in parts if n not in locked and parts[n]]
    if _dup and not _pending_rows:
        raise HTTPException(409, '已提交：%s（需上级打回或反审核）'
                                 % '、'.join(_wk_node_name(n) for n in sorted(_dup)))
    if _dup and _pending_rows and not int(getattr(req, 'only_unsubmitted', 0) or 0):
        _lk = '、'.join(_wk_node_name(n) for n in sorted(_dup))
        _pd = '、'.join(_wk_node_name(n) for n in sorted(_pending_rows))
        raise HTTPException(409, ('可提交：%s' % _pd) + chr(10) + ('重复提交：%s' % _lk))
    pending = [n for n in parts if n not in locked]
    if not pending:
        raise HTTPException(409, '已提交：%s（需上级打回或反审核）'
                                 % '、'.join(_wk_node_name(n) for n in sorted(locked)))
    results = []
    for nid in pending:
        rows = parts[nid]
        off = _wk_official_of_node(week, username, 2, nid) or _wk_editable_of_node(week, username, 2, nid)
        # T-267i348-bis：该组**已有报告**但本次没有它的内容 → 保持原样，不能被空周报覆盖。
        # T-267i352（用户 2026-12-11「空稿要显示未提交」）：没有任何内容的组**一律不建空周报** ——
        #   建了就会变成「已提交/已审核但 0 行」，既不该算提交也不该显示无事项。
        if not rows:
            continue
        if off:
            _wk_replace_items(off['id'], rows)
            dbe('UPDATE weekly_reports SET extras=?, status=?, title=?, submitted_at=?, updated_at=?'
                ' WHERE id=?', (req.extras or '', 'submitted', week, _wk_now(), _wk_now(), off['id']))
            rid = off['id']
        else:
            _ctx = dict(ctx)
            _ctx['node_id'] = nid
            rid = _wk_upsert_report(week, username, _ctx, 'submitted', strict_node=True)
            _wk_replace_items(rid, rows)
            dbe('UPDATE weekly_reports SET extras=?, submitted_at=?, updated_at=? WHERE id=?',
                (req.extras or '', _wk_now(), _wk_now(), rid))
        _wk_stamp_src(rid, username, 'group_leader', nid)   # T-267i357：来源重置为本组「组名-姓名」
        if not _wk_auto_approve_self(week, rid, username, 'group_leader', nid):
            edge = _wk_reviewer_edge('group_leader', nid)
            if edge:
                _wk_notify(edge['account'], username, 'weekly_submit', week,
                           f'{_wk_member_name(username)} 已提交 {week} 周报（{_wk_node_name(nid)}），待您审核')
        results.append({'id': rid, 'node_id': nid, 'node_name': _wk_node_name(nid), 'resubmitted': False})
    audit_log(username, client_ip(request), 'weekly_submit', week,
              f'提交组长周报（{len(results)} 个小组）')
    return {'ok': True, 'status': 'submitted', 'parts': results,
            'report_id': results[0]['id'] if results else 0,
            'resubmitted': False, 'pend': []}


def _wk_submit_member_split(week, username, ctx, req, request):
    """T-267i227：组员提交 —— 每份分片独立提交给对应小组组长审核。"""
    eff = _wk_validate_content(req.content)
    parts = _wk_split_by_node(eff, username, ctx['node_id'])
    exist = _wk_member_parts_state(week, username)
    locked = {int(r['node_id']) for r in exist
              if r['status'] in ('submitted', 'reviewed', 'archived')}
    # T-267i248（用户 2026-12-09）：提交后**不再支持重复提交覆盖** ——
    #   必须上级打回（rejected）或反审核后才能修改；存在未提交分片时仍允许提交剩余分片。
    # T-267i256（用户 2026-12-09「你的校对应该逐个校对本周已经提交的小组」）：
    #   重复判定只看**本次内容涉及的小组**（parts 的 key）——别的组已提交不该拦住本组提交。
    _content_nodes = set(parts.keys())
    _dup = _content_nodes & locked
    _pending = [n for n in parts if n not in locked]
    if _dup and not _pending:
        raise HTTPException(409, '已提交：%s（需上级打回或反审核）'
                                 % '、'.join(_wk_node_name(n) for n in sorted(_dup)))
    if _dup and _pending and not int(getattr(req, 'only_unsubmitted', 0) or 0):
        # T-267i248-bis（用户 2026-12-09）：本次内容里**混有已提交小组** —— 不能静默只提一部分，
        #   先让用户选择：返回修改，或确认「只提交未提交的小组」。
        _lk = '、'.join(_wk_node_name(n) for n in sorted(locked))
        _pd = '、'.join(_wk_node_name(n) for n in sorted(_pending))
        raise HTTPException(409, ('可提交：%s' % _pd) + chr(10) + ('重复提交：%s' % _lk))
    parts = {n: rows for n, rows in parts.items() if n in _pending}
    results = []
    for nid, rows in parts.items():
        off = (_wk_official_of_node(week, username, 1, nid)
               or _wk_editable_of_node(week, username, 1, nid))   # T-267i248-bis：严格按节点；T-267i347：优先复用打回行
        if off and off['status'] in ('submitted', 'reviewed', 'archived'):
            continue                      # 已提交分片不可覆盖（上面已对「全部分片已提交」拦截）
        resub = False
        if off:
            _wk_replace_items(off['id'], rows)
            dbe('UPDATE weekly_reports SET extras=?, status=?, title=?, submitted_at=?, updated_at=?'
                ' WHERE id=?', (req.extras or '', 'submitted', week, _wk_now(), _wk_now(), off['id']))
            rid = off['id']
        else:
            _ctx = dict(ctx)
            _ctx['node_id'] = nid
            rid = _wk_upsert_report(week, username, _ctx, 'submitted', strict_node=True)
            _wk_replace_items(rid, rows)
            dbe('UPDATE weekly_reports SET extras=?, submitted_at=?, updated_at=? WHERE id=?',
                (req.extras or '', _wk_now(), _wk_now(), rid))
        for r in exist:
            # T-267i347-bis：**不能删掉本次复用的那行**（off 来自 exist 快照，状态已从 rejected 翻成 submitted）
            if int(r['node_id']) == nid and r['status'] in ('draft', 'rejected') and r['id'] != rid:
                dbe('DELETE FROM weekly_report_items WHERE report_id=?', (r['id'],))
                dbe('DELETE FROM weekly_reports WHERE id=?', (r['id'],))
        _wk_stamp_src(rid, username, 'member', nid)   # T-267i357：来源重置为本组「组名-姓名」
        if not _wk_auto_approve_self(week, rid, username, 'member', nid):
            edge = _wk_reviewer_edge('member', nid)
            if edge:
                _wk_notify(edge['account'], username, 'weekly_submit', week,
                           f'{_wk_member_name(username)} 已提交 {week} 周报（{_wk_node_name(nid)}），待您审核')
        results.append({'id': rid, 'node_id': nid, 'node_name': _wk_node_name(nid),
                        'resubmitted': resub})
    audit_log(username, client_ip(request), 'weekly_submit', week,
              f'提交组员周报（{len(results)} 个分片）')
    return {'ok': True, 'status': 'submitted', 'parts': results,
            'report_id': results[0]['id'] if results else 0,
            'resubmitted': any(x['resubmitted'] for x in results), 'pend': []}


@app.post('/api/weekly/save')
def weekly_save(req: WeeklySaveReq, username: str = Depends(require_auth), request: Request = None, role: str = ''):
    """T-263 多草稿：report_id 定向覆盖本人草稿/打回行；否则新建草稿（title=周-草稿N）。
    归档周全链路只读；已提交/已审核/归档行仅可查看（不可作为保存目标）。"""
    week = _wk_norm_week(req.week or _wk_default_week())
    if _wk_week_archived(week):
        raise HTTPException(409, '该周周报已归档，仅可查看，不能修改')
    # T-267i408（用户 2026-12-14）：**所有周报备注**纳入【字数限制】——默认 2000，超管可调
    text_check_field('wk_extras', req.extras)
    ctx = _weekly_context(username, role)
    if not ctx and not is_admin(username):
        raise HTTPException(403, '您还没有被分配到部门或小组，请联系管理员')
    # T-267i227：组员按看板绑定小组拆分保存（跨组事项分别成稿）
    if ctx and ctx['level'] == 1:
        return _wk_save_member_split(week, username, ctx, req, request)
    if req.report_id:
        row = _wk_report_row(req.report_id)
        if not row or row['username'] != username:
            raise HTTPException(403, '仅可编辑本人的周报草稿')
        if row['week'] != week:
            raise HTTPException(400, '周数不匹配（该草稿属于 %s）' % row['week'])
        if row['status'] not in ('draft', 'rejected'):
            # T-267i322（用户 2026-12-10「已提交后不允许重复提交，但可以保存草稿」）：
            #   目标行已提交/已审核 → **不覆盖**该记录，另存为一份新草稿（同周同名规则），
            #   提交仍由 /api/weekly/submit 拦截（已提交不能重复提交）。
            eff0 = _wk_validate_content(req.content)
            _rid_new = _wk_new_draft(week, username, ctx or _weekly_context(username, role))
            _wk_replace_items(_rid_new, eff0)
            dbe('UPDATE weekly_reports SET extras=?, updated_at=? WHERE id=?',
                (req.extras or '', _wk_now(), _rid_new))
            _t_new = dbq('SELECT title FROM weekly_reports WHERE id=?', (_rid_new,))[0]['title']
            audit_log(username, client_ip(request), 'weekly_save', week,
                      f'已提交记录另存为新草稿「{_t_new}」（{len(req.content or [])} 行）')
            return {'ok': True, 'report_id': _rid_new, 'status': 'draft', 'title': _t_new,
                    'spawned_draft': True}
        eff = _wk_validate_content(req.content)   # T-265 必填校验
        dbe('UPDATE weekly_reports SET extras=?, updated_at=? WHERE id=?', (req.extras or '', _wk_now(), row['id']))
        _wk_replace_items(row['id'], eff)
        audit_log(username, client_ip(request), 'weekly_save', week,
                  f'保存草稿「{row["title"]}」（{row["status"]}，{len(req.content or [])} 行）')
        return {'ok': True, 'report_id': row['id'], 'status': row['status'], 'title': row['title']}
    if not ctx:
        raise HTTPException(403, '您还没有被分配到部门或小组，请联系管理员')
    eff = _wk_validate_content(req.content)   # T-265 必填校验
    rid = _wk_new_draft(week, username, ctx)
    _wk_replace_items(rid, eff)
    dbe('UPDATE weekly_reports SET extras=?, updated_at=? WHERE id=?', (req.extras or '', _wk_now(), rid))
    title = dbq('SELECT title FROM weekly_reports WHERE id=?', (rid,))[0]['title']
    audit_log(username, client_ip(request), 'weekly_save', week,
              f'新建草稿「{title}」（{len(req.content or [])} 行）')
    return {'ok': True, 'report_id': rid, 'status': 'draft', 'title': title}


@app.post('/api/weekly/submit')
def weekly_submit(req: WeeklySaveReq, username: str = Depends(require_auth), request: Request = None, role: str = ''):
    """T-263 提交转正：report_id=草稿转正（title→周名，同层级正式件覆盖内容后删草稿）；
    无 report_id=撰写页内容直提（按 ctx 层级 upsert 正式件）。已审核/归档拦截；归档周只读。"""
    week = _wk_norm_week(req.week or _wk_default_week())
    if _wk_week_archived(week):
        raise HTTPException(409, '该周周报已归档，仅可查看，不能提交')
    text_check_field('wk_extras', req.extras)   # T-267i408：备注字数上限（同保存）
    ctx = _weekly_context(username, role)
    if not ctx:
        raise HTTPException(403, '您还没有被分配到部门或小组，请联系管理员')
    # T-267i227：组员按看板绑定小组拆分提交（各组长分别审核）
    if ctx['level'] == 1:
        return _wk_submit_member_split(week, username, ctx, req, request)
    # T-267i287：组长兼任多个小组 → 按小组拆分提交（单组仍走原路径，行为不变）
    if ctx['level'] == 2 and len(_wk_leader_nodes(username)) > 1:
        return _wk_submit_leader_split(week, username, ctx, req, request)
    children = _wk_children(username, ctx, week)
    # T-267i38（2026-12-02 用户口径）：下级未提交**不妨碍**上级提交——集成允许部分内容，
    # 未提交的下级可后续集成/补交，不再拦截上推（仅保留归档周/已审核等拦截）。
    # pend 仍计算并随响应返回，供前端提示「部分下级未提交」但不阻断。
    # 解析转正目标层级（草稿行自带其创建时的角色层级；直提用当前 ctx）
    src_row = None
    if req.report_id:
        src_row = _wk_report_row(req.report_id)
        if not src_row or src_row['username'] != username:
            raise HTTPException(403, '仅可提交本人的周报草稿')
        if src_row['week'] != week:
            raise HTTPException(400, '周数不匹配（该草稿属于 %s）' % src_row['week'])
        if src_row['status'] not in ('draft', 'rejected'):
            raise HTTPException(409, '该记录已提交/已归档，仅可查看')
        dlevel = src_row['level']
    else:
        dlevel = ctx['level']
    # T-267i92：链末（中心文书）提交 → 'submitted'，**不再自动 archived**——
    #   归档是独立环节，只能由中心文书显式触发（骨架见 weekly_week_flow）。
    status = 'submitted'
    eff = _wk_validate_content(req.content)   # T-265 必填校验
    off = _wk_official_of(week, username, dlevel)
    # T-267i248（用户 2026-12-09）：提交后不再允许重复提交覆盖 ——
    #   已提交（待审核）/已审核/已归档一律拒绝；只有被打回（rejected）或反审核后才能再提交。
    if off and off['status'] in ('submitted', 'reviewed', 'archived'):
        raise HTTPException(409, '已提交，不能修改（需上级打回或反审核）')
    resub = False
    if req.report_id and off:
        # 草稿内容并入正式件（保留 flows 留痕），删除草稿行
        _wk_replace_items(off['id'], eff)
        dbe('''UPDATE weekly_reports SET extras=?, status=?, title=?, submitted_at=?, updated_at=? WHERE id=?''',
            (req.extras or '', status, week, _wk_now(), _wk_now(), off['id']))
        dbe('DELETE FROM weekly_report_items WHERE report_id=?', (src_row['id'],))
        dbe('DELETE FROM weekly_reports WHERE id=?', (src_row['id'],))
        rid = off['id']
    elif req.report_id:
        rid = src_row['id']
        _wk_replace_items(rid, eff)
        dbe('''UPDATE weekly_reports SET status=?, title=?, submitted_at=?, updated_at=? WHERE id=?''',
            (status, week, _wk_now(), _wk_now(), rid))
    else:
        rid = _wk_upsert_report(week, username, ctx, status)
        _wk_replace_items(rid, eff)
        dbe('UPDATE weekly_reports SET extras=?, submitted_at=?, updated_at=? WHERE id=?',
            (req.extras or '', _wk_now(), _wk_now(), rid))
    # T-267i357：进入下一节点 → 来源重置为上一用户（文书提交不改）
    _wk_stamp_src(rid, username, ctx.get('role_key') or '', ctx.get('node_id') or 0)
    _self_ok = _wk_auto_approve_self(week, rid, username, ctx.get('role_key') or '', ctx.get('node_id') or 0)
    if ctx.get('reviewer') and not _self_ok:
        rv = ctx['reviewer']
        _wk_notify(rv['account'], username, 'weekly_submit', week,
                   (f'{_wk_member_name(username)} 重新提交了 {week} 周报（{_WEEKLY_ROLE_NAME.get(ctx["role_key"], "")}，内容已覆盖原稿），待您审核'
                    if resub else
                    f'{_wk_member_name(username)} 已提交 {week} 周报（{_WEEKLY_ROLE_NAME.get(ctx["role_key"], "")}），待您审核'))
    audit_log(username, client_ip(request), 'weekly_submit', week,
              f'{"重新" if resub else ""}提交周报（层级 {dlevel}，状态 {status}）')
    # T-267i38：附未提交下级名单——仅提示，不阻断（提交本身已成功）
    # T-267i286（用户 2026-12-10）：未提交名单**剔除当周无汇报事项的人**（没事项不必催、也不该出现在提示里）
    pend_names = [c['name'] for c in children
                  if c['is_chain'] and not c.get('no_items')
                  and c['status'] not in ('submitted', 'reviewed', 'archived')]
    return {'ok': True, 'status': status, 'resubmitted': resub, 'report_id': rid, 'pend': pend_names}


@app.get('/api/weekly/view')
def weekly_view(week: str = '', target: str = '', level: int = 0, node: int = 0,
                role: str = '', username: str = Depends(require_auth)):
    """查看周报内容（快照只读）：审核人看下级；**本人看自己**（T-250j 历史周报）；管理员任意。
    T-267i41：level 给定时取该层级行（多角色者本人即下级——文书视角查看自己组长层提交）。"""
    week = _wk_norm_week(week or _wk_default_week())
    rep = _wk_report_of_level(week, target, level, node) if level else _wk_report_of(week, target)
    if not rep:
        raise HTTPException(404, '该成员本周暂无周报')
    if not is_admin(username) and target != username:
        # T-267i41：审核边按**被查看行自身**的岗位/层级计算（多角色者不再用全局最高岗串用）
        edge = _wk_reviewer_edge(rep['role_key'], rep['node_id'])
        # T-267i212：专项组长对**本组成员**的组员层周报有协同查看/审核资格
        #   （跨组兼职者只在常规组提交，专项组长的审核边不是他 → 原会 403）
        if (not edge or edge['account'] != username) and not (
                rep['level'] == 1 and _wk_special_leader_covers(username, target)):
            raise HTTPException(403, '您不是该成员的周报审核人，无权查看')
    items = _wk_backfill_src_label([dict(r) for r in dbq('SELECT seq, category, board, item, progress, src_card, src_name, src_grp, src_label, src_chain, row_meta FROM weekly_report_items'
                                  ' WHERE report_id=? ORDER BY seq', (rep['id'],))], rep['username'])
    # T-267i449（用户 2026-12-18 16:52「所有地方的来源链都要同一套逻辑」）：
    #   查看内容（周报撰写展开 / 周报历史展开）与编辑表、拉取、集成、链接候选同口径 ——
    #   完整责任链（板块负责人→事项负责人→组长→部门文书→部门长→中心文书→中心负责人→总经理）
    #   按**当前查看者**的角色节点裁剪；同时回填小组（事项→板块→看板绑定节点）。
    _wk_items_with_board(items)
    _vctx = _weekly_context(username, role) if username else None
    if _vctx:
        _wk_apply_ctx_chains(items, username, _vctx)
    flows = [dict(r) for r in dbq('SELECT reviewer, action, comment, created_at FROM weekly_report_flows'
                                  ' WHERE report_id=? ORDER BY id DESC LIMIT 10', (rep['id'],))]
    for _f in flows:
        _f['reviewer_label'] = _p_labels(_f.get('reviewer') or '')   # T-267i464：审核留痕显示 姓名（账号）
    return {'report': rep, 'items': items, 'flows': flows}


@app.post('/api/weekly/review')
def weekly_review(req: WeeklyReviewReq, username: str = Depends(require_auth), request: Request = None):
    week = _wk_norm_week(req.week or _wk_default_week())
    # T-267i41：level 给定时定位被审核人**该层级**的行（本人兼任下级时严格隔离——文书审自己的组长件）
    rep = _wk_report_of_level(week, req.target, req.level, req.node) if req.level else _wk_report_of(week, req.target)
    if not rep:
        raise HTTPException(404, '该成员本周暂无周报')
    if not is_admin(username):
        # T-267i41：审核边按**被审核行自身**的岗位/层级计算（多角色者不再按全局最高岗串用）；
        # 文书视角审核自己组长层提交=合法第三人场景，不做视角角色相等校验（跨层审核是本需求的应有之义）
        edge = _wk_reviewer_edge(rep['role_key'], rep['node_id'])
        if (not edge or edge['account'] != username) and not (
                rep['level'] == 1 and _wk_special_leader_covers(username, req.target)):
            raise HTTPException(403, '您不是该成员的周报审核人')
    action = req.action if req.action in ('approve', 'reject', 'unreview') else None
    if not action:
        raise HTTPException(400, '操作类型不正确')
    if _wk_week_archived(week):
        raise HTTPException(409, '该周周报已归档，仅可查看，不能审核/打回/反审核')
    # 状态机（T-250e + T-263）：submitted → approve(reviewed)/reject(rejected 打回)；reviewed → unreview(rejected 打回)
    if action == 'unreview':
        if rep['status'] != 'reviewed':
            raise HTTPException(409, '该周报尚未审核，无需反审核（未审核的周报请用「驳回」）')
        new_status = 'rejected'
    elif rep['status'] != 'submitted':
        raise HTTPException(409, '该成员本周无待审核的周报' +
                            ('；如需撤回已审核的周报请用「反审核」' if rep['status'] == 'reviewed' else ''))
    else:
        new_status = 'reviewed' if action == 'approve' else 'rejected'
    dbe('UPDATE weekly_reports SET status=?, updated_at=? WHERE id=?', (new_status, _wk_now(), rep['id']))
    dbe('INSERT INTO weekly_report_flows (report_id, reviewer, action, comment) VALUES (?,?,?,?)',
        (rep['id'], username, action, req.comment or ''))
    if action == 'approve':
        _wk_notify(req.target, username, 'weekly_approve', week,
                   f'{_wk_member_name(username)} 已审核通过您的 {week} 周报')
    elif action == 'reject':
        _wk_notify(req.target, username, 'weekly_reject', week,
                   f'{_wk_member_name(username)} 驳回了您的 {week} 周报：{req.comment or "请修改后重新提交"}',
                   popup=True)   # T-267i269：打回要即时弹窗（不能只躺消息中心）
    else:
        # T-267i441（用户 2026-12-18 15:23「如果上级角色就是用户自己，当反审核时就不要弹窗提示了」）：
        #   上级=本人（自审/自动通过后反审核自己）→ 不弹窗（popup=0），只留站内消息
        _self_rev = (req.target == username)
        _wk_notify(req.target, username, 'weekly_unreview', week,
                   f'{_wk_member_name(username)} 反审核并打回了您的 {week} 周报'
                   + (f'：{req.comment}' if req.comment else '，请修改后重新提交'),
                   popup=(not _self_rev))
    audit_log(username, client_ip(request), 'weekly_review', week,
              f'{action} {req.target} 的周报' + (f'：{req.comment}' if req.comment else ''))
    return {'ok': True, 'status': new_status}


@app.get('/api/weekly/board')
def weekly_board(week: str = '', role: str = '', username: str = Depends(require_auth)):
    """填报状态看板：上一级查看下一级已提交/未提交人员（role=多角色人员指定岗位）"""
    week = _wk_norm_week(week or _wk_default_week())
    ctx = _weekly_context(username, role)
    if ctx:
        children = _wk_children(username, ctx, week)
        done = sum(1 for c in children if c['status'] in ('submitted', 'reviewed', 'archived'))
        return {'mode': 'chain', 'week': week, 'level': ctx['level'], 'role_name': ctx['role_name'],
                'children': children, 'summary': {'total': len(children), 'submitted': done}}
    if is_admin(username):
        return {'mode': 'admin', 'week': week, 'centers': _wk_admin_board(week)}
    return {'mode': 'none', 'week': week, 'children': [], 'summary': {'total': 0, 'submitted': 0}}


@app.post('/api/weekly/remind')
def weekly_remind(req: WeeklyRemindReq, username: str = Depends(require_auth), request: Request = None):
    """催促未填报的下级（同一周同一人 **半小时** 内只发一次，防轰炸——T-250j 用户口径）"""
    week = _wk_norm_week(req.week or _wk_default_week())
    if _wk_week_archived(week):
        raise HTTPException(409, '该周周报已归档，仅可查看，无需催促')
    ctx = _weekly_context(username, req.role)   # T-267i3：按当前角色锚算链下级（与下级状态卡口径一致，多角色切换后可催促）
    allowed = set(c['account'] for c in _wk_children(username, ctx, week) if c['is_chain']) if ctx else set()
    sent, skipped = [], []
    for t in req.targets or []:
        if t not in allowed:
            skipped.append({'account': t, 'reason': '跨级人员不可催促（仅限自己的链上下级）'})
            continue
        r = dbq('SELECT count, last_at FROM weekly_report_reminds WHERE week=? AND target=?', (week, t))
        if r and r[0]['last_at']:
            try:
                el = (datetime.now() - datetime.strptime(r[0]['last_at'], '%Y-%m-%d %H:%M')).total_seconds()
                if el < 1800:
                    skipped.append({'account': t, 'reason': '半小时内已催促过'})
                    continue
            except ValueError:
                pass
        _wk_notify(t, username, 'weekly_remind', week,
                   f'{_wk_member_name(username)} 催促您尽快提交 {week} 周报',
                   popup=True)   # T-267i269（用户 2026-12-09）：催促要即时弹窗
        if r:
            dbe('UPDATE weekly_report_reminds SET count=count+1, last_at=? WHERE week=? AND target=?',
                (_wk_now(), week, t))
        else:
            dbe('INSERT INTO weekly_report_reminds (week, target, count, last_at) VALUES (?,?,1,?)',
                (week, t, _wk_now()))
        sent.append(t)
    audit_log(username, client_ip(request), 'weekly_remind', week, f'催促 {len(sent)} 人')
    return {'ok': True, 'sent': sent, 'skipped': skipped}


class CardWeekRemindReq(BaseModel):
    week: str = ''


@app.post('/api/cards/{card_id}/week_remind')
def card_week_remind(card_id: str, req: CardWeekRemindReq,
                     username: str = Depends(require_auth), request: Request = None):
    """T-267i189（用户 2026-12-07）：事项「每周进展」催更。

    权限：**板块负责人**（该事项所属板块的 owner）或管理员；
    目标：该事项的负责人（cards.owner 存姓名 → 反查账号），排除自己；
    节流：同一 (事项, 周, 被催人) **半小时只发一次**（与周报催促各自独立计数）；
    周校验：只能催事项周数范围内的周（前端仅当周显示按钮，后端仍校验）。
    """
    row = dbq('SELECT card_id, card_name, owner, board_id, column_id, column_name, week_no '
              'FROM cards WHERE card_id=? AND deleted=0', (card_id,))
    if not row:
        raise HTTPException(404, '事项不存在')
    c = row[0]
    wk = (req.week or '').strip()
    weeks = [x.strip() for x in (c['week_no'] or '').split(';') if x.strip()]
    if not wk or wk not in weeks:
        raise HTTPException(400, '该周不在本事项的周数范围内')
    # 权限：管理员 或 该板块负责人
    if not is_admin(username):
        own = ''
        r2 = dbq('SELECT owner FROM board_columns WHERE board_id=? AND column_id=? LIMIT 1',
                 (c['board_id'], c['column_id'])) if (c['column_id'] or '').strip() else []
        if not r2 and (c['column_name'] or '').strip():
            r2 = dbq('SELECT owner FROM board_columns WHERE board_id=? AND column_name=? LIMIT 1',
                     (c['board_id'], c['column_name'].strip()))
        own = (r2[0]['owner'] if r2 else '') or ''
        owners = {x.strip() for x in own.replace(',', ';').split(';') if x.strip()}
        if username not in owners:
            raise HTTPException(403, '只有该板块负责人可以催促')
    nm_acc = {r['name']: r['account'] for r in
              dbq("SELECT name, account FROM team_members WHERE IFNULL(account,'')<>''") if r['name']}
    targets = []
    for nm in [x.strip() for x in (c['owner'] or '').split(';') if x.strip()]:
        acc = nm_acc.get(nm) or nm
        if acc and acc != username and acc not in targets:
            targets.append(acc)
    if not targets:
        raise HTTPException(400, '这是您自己的事项，不用催促')
    sent, skipped = [], []
    for t in targets:
        r = dbq('SELECT count, last_at FROM card_week_reminds WHERE card_id=? AND week=? AND target=?',
                (card_id, wk, t))
        if r and r[0]['last_at']:
            try:
                el = (datetime.now() - datetime.strptime(r[0]['last_at'], '%Y-%m-%d %H:%M')).total_seconds()
                if el < 1800:
                    skipped.append({'account': t, 'reason': '半小时内已催过'})
                    continue
            except ValueError:
                pass
        _wk_notify(t, username, 'card_week_remind', card_id,
                   f'{_wk_member_name(username)} 催您更新「{c["card_name"]}」{wk} 的每周进展')
        if r:
            dbe('UPDATE card_week_reminds SET count=count+1, last_at=? '
                'WHERE card_id=? AND week=? AND target=?', (_wk_now(), card_id, wk, t))
        else:
            dbe('INSERT INTO card_week_reminds (card_id, week, target, count, last_at) '
                'VALUES (?,?,?,1,?)', (card_id, wk, t, _wk_now()))
        sent.append(t)
    audit_log(username, client_ip(request), 'card_week_remind', card_id,
              f'{wk} 催更 {len(sent)} 人（跳过 {len(skipped)}）')
    return {'ok': True, 'sent': sent, 'skipped': skipped}


_WK_CHAIN_ORDER = ['member', 'group_leader', 'dept_clerk', 'dept_head', 'center_clerk']   # T-267i92：5 级链（中心文书=链末）


@app.get('/api/weekly/history')
def weekly_history(role: str = '', username: str = Depends(require_auth)):
    """T-263 历史周报改版：ctx（流程栏/角色切换）+ 本人周报（按当前角色隔离）+ 链上下级正式件 + 各周归档标记。
    role=多角色人员指定查看岗位；下级仅展示正式件（submitted/reviewed/archived/rejected），草稿对上级不可见。
    T-264 超管视角：超级管理员（仅内置 admin）可切换任意链角色，查看该角色下**全部人员**的非草稿周报；
    草稿仅本人可见（超管列表同样不展示他人草稿）。响应附 srcs（各周报的来源人集合，供历史页来源人筛选）。"""
    admin_view = is_admin(username)   # T-265b：超级管理员+普通管理员均可切角色看全员（但无删除权）
    ctx = _weekly_context(username, role)
    own = []
    children = []
    super_view = False
    if admin_view:
        super_view = True
        rk = role if role in _WK_CHAIN_ORDER else 'member'
        own = [dict(r) for r in dbq('''SELECT id, week, username, name, level, role_key, node_id, status, extras,
                                              title, submitted_at, updated_at
                                       FROM weekly_reports WHERE username=? AND role_key=? ORDER BY id DESC''',
                                    (username, rk))]
        # 该角色下全部人员的非草稿周报（草稿仅本人可见，超管列表同样不展示）
        children = [dict(r) for r in dbq('''SELECT id, week, username, name, level, role_key, node_id, status, extras, title, submitted_at, updated_at
                                            FROM weekly_reports WHERE role_key=? AND status!='draft' ORDER BY id DESC''', (rk,))]
        ctx = {'role_key': rk, 'role_name': _WEEKLY_ROLE_NAME.get(rk, ''),
               'my_roles': [{'role_key': k, 'role_name': _WEEKLY_ROLE_NAME.get(k, ''),
                             'level': _WEEKLY_LVL.get(k, 0)} for k in _WK_CHAIN_ORDER],
               'super_view': True}   # 管理员视角标记（仅控制查看范围，无删除权）
    else:
        if ctx:
            own = [dict(r) for r in dbq('''SELECT id, week, username, name, level, role_key, node_id, status, extras,
                                                  title, submitted_at, updated_at
                                           FROM weekly_reports WHERE username=? AND role_key=? ORDER BY id DESC''',
                                        (username, ctx['role_key']))]
        else:
            own = [dict(r) for r in dbq('''SELECT id, week, username, name, level, role_key, node_id, status, extras,
                                                  title, submitted_at, updated_at
                                           FROM weekly_reports WHERE username=? ORDER BY id DESC''', (username,))]
        if ctx:
            _kids = _wk_children(username, ctx, _wk_default_week())
            _kid_map = {c['account']: c for c in _kids}      # T-267i250：保留 is_collab 标记
            accs = [c['account'] for c in _kids]
            if accs:
                marks = ','.join('?' * len(accs))
                children = [dict(r) for r in dbq(f'''SELECT id, week, username, name, level, role_key, node_id, status, extras, title, submitted_at, updated_at
                                                     FROM weekly_reports WHERE username IN ({marks})
                                                     AND status IN ('submitted','reviewed','archived','rejected') ORDER BY id DESC''', accs)]
                for _r in children:
                    _r['is_collab'] = bool((_kid_map.get(_r['username']) or {}).get('is_collab'))
    # T-267i360：周列表追溯到**最早的板块周**（周报 + 事项每周进展 取并集）——提前算好，占位行要用
    _allweeks = {r['week'] for r in dbq('SELECT DISTINCT week FROM weekly_reports')}
    _allweeks |= {r['week'] for r in dbq('SELECT DISTINCT week FROM card_week_progress')}
    all_weeks = sorted(_allweeks, key=week_sort_key)
    # T-267i347（用户 2026-12-11「为什么会有两个重复的」）：同周/同层/同节点只留一条非草稿行
    #   （历史上「打回后重交」曾多建一条 → 列表出现两条一模一样的「我的提交」）；
    #   草稿仍允许多份（T-263 多草稿），不受影响。
    if own:
        _seen_k, _own2 = set(), []
        for _r in own:                      # 查询已按 id DESC，新的在前
            if _r.get('status') == 'draft':
                _own2.append(_r)
                continue
            _k = (_r['week'], _r['level'], _r.get('node_id') or 0)
            if _k in _seen_k:
                continue
            _seen_k.add(_k)
            _own2.append(_r)
        own = _own2
    # T-267i227：只保留「审核边=我×当前角色」的分片 —— 拆分后同一成员有多份，
    #   其他组的分片不归我审，不能出现在我的历史列表里（否则会显示可审核但实际 403）
    if ctx and not super_view:
        _keep = []
        for _r in children:
            _e = _wk_reviewer_edge(_r['role_key'], _r['node_id'])
            if _e and _e['account'] == username and _e['role_key'] == ctx['role_key']:
                _keep.append(_r)
        children = _keep
    # T-267i347：下级列表同样「同周/同人/同层/同节点只留最新一条」—— 历史重交产生的重复行不再重复展示
    if children:
        _seen_c, _ch2 = set(), []
        for _r in children:
            _k = (_r['week'], _r['username'], _r['level'], _r.get('node_id') or 0)
            if _k in _seen_c:
                continue
            _seen_c.add(_k)
            _ch2.append(_r)
        children = _ch2
    # T-267i227：历史行补小组名（同周拆分后多份，需区分是哪个组的分片）
    # T-267i249-bis（用户 2026-12-09）：「当前节点」列要显示**该节点负责人姓名**（如 组长（贺凡成））——
    #   按本行 (role_key, node_id) 的审核边取下一节点负责人（链末无上级 → 空）。
    # T-267i318（用户 2026-12-10）：周报历史**人员齐全** —— 每周按当前角色链的成员补齐占位行，
    #   当周没有提交的成员也出现（状态显示「无事项」或「未提交」），不再是「只列有记录的人」。
    if ctx and not super_view:
        try:
            # T-267i361（用户 2026-12-11「之前的还是没有」）：占位周 = **全部历史周**（不止有记录的周），
            #   这样 44 周以前每个周都有一行（默认折叠，不会刷屏）
            _weeks = all_weeks or [_wk_default_week()]
            # T-267i353（用户 2026-12-11「未提交也要显示，历史里要有全量下级」）：
            #   去重键带上节点 —— 同人多个小组分片时，某个组没提交也要补一行（原来按账号去重，
            #   只要有一个组有记录，其他组就被「吃掉」不显示）。
            _have = {(r['week'], r['username'], int(r.get('node_id') or 0)) for r in children}
            _ph = -1
            # T-267i364（用户 2026-12-11「进入周报历史明显卡顿」）：下级名单**只算一次**。
            #   原来每个周都调一次 `_wk_children`（71 周 × 十几次查询 → 接口 1.4s），
            #   占位行只需要「身份信息」（账号/姓名/节点/岗位），与周无关，复用即可。
            try:
                _kids_once = _wk_children(username, ctx, _wk_default_week())   # 用**本周**的名单（最新人员）
            except Exception:
                _kids_once = []
            for _w in _weeks:
                _ros = _kids_once
                _seen_acc = set()
                for _m in _ros:
                    _k2 = (_m['account'], int(_m.get('node_id') or 0))
                    if _k2 in _seen_acc:
                        continue
                    _seen_acc.add(_k2)
                    if (_w, _m['account'], int(_m.get('node_id') or 0)) in _have:
                        continue
                    _have.add((_w, _m['account'], int(_m.get('node_id') or 0)))
                    children.append({
                        'id': _ph, 'week': _w, 'username': _m['account'], 'name': _m['name'],
                        'level': _m.get('level', 0), 'role_key': _m.get('role_key', ''),
                        'node_id': _m.get('node_id', 0), 'status': 'none',
                        'extras': '', 'title': '', 'submitted_at': '', 'updated_at': '',
                        'is_collab': bool(_m.get('is_collab')), 'no_items': bool(_m.get('no_items')),
                        'placeholder': True,
                    })
                    _ph -= 1
        except Exception:
            pass
    # T-267i358（用户 2026-12-11「我的周报也要提前列清」）：**我的提交**同样按这些周补全分片 ——
    #   与下级占位共用同一套周集合（own ∪ children ∪ 本周），否则「下级有记录、自己没记录」的周
    #   会一条我的提交都不显示。
    if ctx and not super_view:
        try:
            _my_nodes = [(int(r.get('node_id') or 0), r.get('node_name') or '')
                         for r in (ctx.get('my_roles') or []) if r.get('role_key') == ctx['role_key']]
            _my_nodes = [n for n in _my_nodes if n[0]] or [(int(ctx.get('node_id') or 0), '')]
            _have_own = {(r['week'], int(r.get('node_id') or 0)) for r in own}
            _ph2 = -1000
            for _w in _weeks:
                for _nid, _nnm in _my_nodes:
                    if (_w, _nid) in _have_own:
                        continue
                    _have_own.add((_w, _nid))
                    own.append({'id': _ph2, 'week': _w, 'username': username, 'name': _wk_member_name(username),
                                'level': ctx['level'], 'role_key': ctx['role_key'], 'node_id': _nid,
                                'status': 'none', 'extras': '', 'title': '', 'submitted_at': '', 'updated_at': '',
                                'is_collab': False, 'no_items': False, 'placeholder': True})
                    _ph2 -= 1
        except Exception:
            pass
    # T-267i323（用户 2026-12-10「这两行没按无事项显示」）：真实记录也标注「有没有事项」——
    #   行内事项数为 0（空周报）→ 前端状态显示【无事项】，与提交与否无关。
    _item_cnt = {}
    _rids_all = [r['id'] for r in own + children if int(r.get('id') or 0) > 0]
    if _rids_all:
        _mk = ','.join('?' * len(_rids_all))
        for _x in dbq('SELECT report_id, COUNT(*) c FROM weekly_report_items WHERE report_id IN (%s) GROUP BY report_id' % _mk, tuple(_rids_all)):
            _item_cnt[_x['report_id']] = _x['c']
    _ntype = {r['id']: r['node_type'] for r in dbq('SELECT id, node_type FROM org_nodes')}
    # T-267i360：**已归档周用快照展示** —— 归档后的历史不随人员/架构调整而变化
    _snaps = {}
    _arch_weeks = {r['week'] for r in dbq('SELECT week FROM weekly_archive')}
    if _arch_weeks:
        _ids = [r['id'] for r in own + children if int(r.get('id') or 0) > 0 and r.get('week') in _arch_weeks]
        if _ids:
            _mk3 = ','.join('?' * len(_ids))
            for _x in dbq('SELECT id, snap_json FROM weekly_reports WHERE id IN (%s)' % _mk3, tuple(_ids)):
                if _x['snap_json']:
                    try:
                        import json as _json
                        _snaps[_x['id']] = _json.loads(_x['snap_json'])
                    except Exception:
                        pass
    for _r in own + children:
        _r['node_name'] = _wk_node_name(_r.get('node_id') or 0)
        _sn = _snaps.get(_r.get('id'))
        if _sn:
            _r['name'] = _sn.get('name') or _r.get('name') or ''
            _r['node_name'] = _sn.get('node_name') or _r.get('node_name') or ''
            if _sn.get('title'):
                _r['title'] = _sn['title']
        if not _r.get('placeholder'):
            _r['no_items'] = (_item_cnt.get(_r.get('id'), 0) == 0)
        # T-267i309（用户 2026-12-10）：本人行也要区分小组（常规/专项），与下级行同款展示
        _r['node_type'] = _ntype.get(int(_r.get('node_id') or 0), '')
        try:
            _edge = _wk_reviewer_edge(_r.get('role_key') or '', int(_r.get('node_id') or 0))
            _r['node_person'] = ((_edge or {}).get('name') or '').strip()
            # T-267i310（用户 2026-12-10「已经到部门文书了，为什么还在组长」）：
            #   已审核的行要**推进一环** —— 组员件被组长审完后，当前环节就是部门文书。
            _stage = dict(_edge or {})
            # T-267i315（用户 2026-12-10「还没提交怎么回到部门长」）：
            #   已审核 ≠ 一定推进 —— 只有**上一环节本人已提交自己的周报**，流程才真正上移；
            #   否则停在这一环（T-267i226 的口径）。逐级上溯，遇未提交即停。
            if (_r.get('status') == 'reviewed') and _edge:
                _guard = 0
                while _guard < 4:
                    _guard += 1
                    _nrk = _stage.get('role_key') or ''
                    _nnid = int(_stage.get('node_id') or 0)
                    if not _nrk or not _nnid:
                        break
                    _has = dbq('SELECT 1 FROM weekly_reports WHERE week=? AND role_key=? AND node_id=? '
                               "AND status IN ('submitted','reviewed','archived') LIMIT 1",
                               (_r.get('week'), _nrk, _nnid))
                    if not _has:
                        break          # 该环节尚未提交 → 流程停在这里
                    _nx = _wk_reviewer_edge(_nrk, _nnid)
                    if not _nx:
                        break
                    _stage = _nx
            _r['node_stage_role'] = _stage.get('role_key') or ''
            _r['node_stage_name'] = (_stage.get('name') or '').strip()
        except Exception:
            _r['node_person'] = ''
            _r['node_stage_role'] = ''
            _r['node_stage_name'] = ''
    # T-267i317（用户 2026-12-10「周报历史的排序参考周报撰写」）：
    #   历史列表按**小组顺序 + 姓名**排（与撰写页集成列表同一口径），不再按记录 id 倒序。
    try:
        _ord_src = _wk_children(username, ctx, _wk_default_week()) if ctx else []
        _node_ord = {}
        for _c in _ord_src:
            _n = int(_c.get('node_id') or 0)
            if _n not in _node_ord:
                _node_ord[_n] = len(_node_ord)

        def _hist_key(_x):
            return (_node_ord.get(int(_x.get('node_id') or 0), 999),
                    _x.get('name') or '', -int(_x['id']))
        own.sort(key=_hist_key)
        children.sort(key=_hist_key)
        for _i, _r in enumerate(own):
            _r['sort_idx'] = _i
        for _i, _r in enumerate(children):
            _r['sort_idx'] = _i
    except Exception:
        pass
    archives = {r['week']: r['archived_at'] for r in dbq('SELECT week, archived_at FROM weekly_archive')}
    # T-264：各周报的来源人集合（历史页来源人筛选用；src_name 行内「;」分隔）
    ids = [r['id'] for r in own] + [r['id'] for r in children]
    srcs = {}
    if ids:
        marks = ','.join('?' * len(ids))
        for r in dbq(f"SELECT report_id, src_name FROM weekly_report_items WHERE report_id IN ({marks}) AND IFNULL(src_name,'')!=''",
                     ids):
            for nm in (r['src_name'] or '').replace('；', ';').split(';'):
                nm = nm.strip()
                if nm:
                    srcs.setdefault(r['report_id'], set()).add(nm)
    srcs = {k: sorted(v) for k, v in srcs.items()}
    # T-267i13：打回行附**最新打回意见**（weekly_report_flows 最新 action='reject' 的 comment）——
    # 历史列表在备注位置改显打回意见（前端 _hkRemarkHtml）
    rej = {}
    rids = [r['id'] for r in own + children if r['status'] == 'rejected']
    if rids:
        marks = ','.join('?' * len(rids))
        for r in dbq(f"SELECT report_id, comment, created_at FROM weekly_report_flows "
                     f"WHERE action='reject' AND report_id IN ({marks}) ORDER BY id DESC", rids):
            rej.setdefault(r['report_id'], (r['comment'] or ''))   # id DESC → 首条即最新
    for r in own + children:
        if r['status'] == 'rejected':
            r['reject_comment'] = rej.get(r['id'], '')
    return {'ctx': ctx, 'own': own, 'children': children, 'archives': archives,
            'super_view': super_view, 'srcs': srcs, 'weeks': all_weeks}


def _wk_board_name_map(src_cards):
    """src_card（可含 `;` 多链接）→ {card_id: 看板名} 批量反查（T-267i223）。"""
    ids = set()
    for sc in src_cards:
        for cid in str(sc or '').replace('；', ';').split(';'):
            cid = cid.strip()
            if cid:
                ids.add(cid)
    name_map = {}
    if ids:
        marks = ','.join('?' * len(ids))
        for r in dbq(f'''SELECT cd.card_id AS card_id,
                             IFNULL(b.board_name, cd.board_name) AS board_name
                      FROM cards cd LEFT JOIN boards b ON b.board_id = cd.board_id
                      WHERE cd.card_id IN ({marks})''', tuple(ids)):
            name_map[r['card_id']] = (r['board_name'] or '').strip()
    return name_map


def _wk_join_board_names(src_card, name_map):
    """一行可能挂多个事项链接 → 看板名去重后以「、」拼接。"""
    names = []
    for cid in str(src_card or '').replace('；', ';').split(';'):
        cid = cid.strip()
        n = name_map.get(cid) if cid else ''
        if n and n not in names:
            names.append(n)
    return '、'.join(names)


def _wk_items_with_board(items):
    """给周报行补 **board_name**（T-267i223：组员/组长编辑表格的【看板】列）。

    weekly_report_items 只存板块名快照（board=板块名），没有看板名 →
    按 src_card 反查 cards.board_id → boards.board_name；合并行的多链接取并集（、分隔）。
    卡已被删/不可见时回退 cards.board_name 冗余值；查不到则空串（前端显示「—」）。
    """
    name_map = _wk_board_name_map([it.get('src_card') for it in items])
    for it in items:
        it['board_name'] = _wk_join_board_names(it.get('src_card'), name_map)
        # T-267i436：回填行也带【小组】（事项→板块→看板绑定 node，按 id 链解析；前端不再显示「—」）
        _cid0 = next((x.strip() for x in str(it.get('src_card') or '').replace('；', ';').split(';') if x.strip()), '')
        if _cid0:
            _cr = dbq('SELECT board_id, column_id FROM cards WHERE card_id=?', (_cid0,))
            if _cr:
                _nid = _wk_row_group_node(_cr[0]['board_id'], _cr[0]['column_id'], _cid0, '')
                if _nid:
                    it['node_id'] = int(_nid)
                    it['group_name'] = _wk_node_name(int(_nid))
    return items


def _wk_dest_of_card(card_id, username):
    """单个事项的去向「组名-组长」—— 按**事项→板块→看板**解析小组（T-267i381）。"""
    if not card_id:
        return ''
    cr = dbq('SELECT board_id, column_id FROM cards WHERE card_id=?', (card_id,))
    if not cr:
        return ''
    nid = _wk_row_group_node(cr[0]['board_id'], cr[0]['column_id'], card_id, username)
    if not nid:
        return ''
    e = _wk_reviewer_edge('member', int(nid))
    nm = ((e or {}).get('name') or '').strip()
    grp = _wk_node_name(int(nid))
    return ('%s-%s' % (grp, nm)) if (grp and nm) else nm


def _wk_dest_by_board(board_ids, username):
    """看板 → 去向（该看板绑定小组的组长姓名），按看板去重计算（T-267i228）。"""
    out = {}
    for bid in {b for b in (board_ids or []) if b}:
        _nid = int(_wk_board_group_node(bid, username) or 0)
        e = _wk_reviewer_edge('member', _nid)
        _nm = ((e or {}).get('name') or '').strip()
        _grp = _wk_node_name(_nid) if _nid else ''
        # T-267i369（用户 2026-12-11）：去向与来源同款 —— 「组名-组长姓名」
        out[bid] = ('%s-%s' % (_grp, _nm)) if (_grp and _nm) else _nm
    return out


def _wk_items_with_dest(items, username, fallback_node=0):
    """给组员周报行补 **dest**（去向）—— T-267i228（用户 2026-12-08）。

    去向 = 该行提交后流转到的下一处理人（小组组长），口径与提交分流**完全同源**
    （`_wk_row_target_node` 只认**首个**事项链接）：
      行 → 首个 src_card → 事项所属看板 → 看板绑定小组 → 该组组长。
    · 首个链接取不到看板 / 看板未绑定小组 → 回退提交节点 fallback_node 的审核人
      （与提交时 `or fallback` 一致，保证列上显示的就是真正会收到它的人）。
    """
    items = items or []
    ids = set()
    for it in items:
        for cid in str(it.get('src_card') or '').replace('；', ';').split(';'):
            if cid.strip():
                ids.add(cid.strip())
    board_of = {}
    if ids:
        marks = ','.join('?' * len(ids))
        for r in dbq(f'SELECT card_id, board_id FROM cards WHERE card_id IN ({marks})', tuple(ids)):
            board_of[r['card_id']] = r['board_id']
    _dest_cache = {}
    for _cid in ids:
        _dest_cache[_cid] = _wk_dest_of_card(_cid, username)   # T-267i381：事项级去向
    fb = ''
    if fallback_node:
        e = _wk_reviewer_edge('member', int(fallback_node))
        _fnm = ((e or {}).get('name') or '').strip()
        _fgrp = _wk_node_name(int(fallback_node))
        fb = ('%s-%s' % (_fgrp, _fnm)) if (_fgrp and _fnm) else _fnm
    for it in items:
        first = next((c.strip() for c in
                      str(it.get('src_card') or '').replace('；', ';').split(';') if c.strip()), '')
        nm = _dest_cache.get(first, '') if first else ''
        it['dest'] = nm or fb
    return items


@app.get('/api/weekly/parts')
def weekly_parts(week: str = '', level: int = 1, username: str = Depends(require_auth)):
    """T-267i227：本人某周某层级的**全部分片**（跨组拆分后的每一份：节点/状态/内容）。

    组员被打回后编辑时，前端据此合并展示：只有被打回的分片可编辑，其余置灰只读。
    """
    week = _wk_norm_week(week or _wk_default_week())
    out = []
    for r in dbq("""SELECT id, node_id, status, title, extras, submitted_at, updated_at
                    FROM weekly_reports WHERE week=? AND username=? AND level=? ORDER BY id""",
                 (week, username, level)):
        items = [dict(x) for x in dbq(
            "SELECT seq, category, board, item, progress, src_card, src_name, src_grp, src_label, src_chain"
            " FROM weekly_report_items WHERE report_id=? ORDER BY seq", (r['id'],))]
        _wk_items_with_board(items)
        for _it in items:
            _it['src_chain'] = _wk_chain_load(_it.get('src_chain'))   # T-267i402
        _wk_items_with_dest(items, username, r['node_id'])   # T-267i228：组员【去向】列
        _wk_apply_ctx_chains(items, username, {'username': username, 'role_key': 'member',
                                               'level': int(level or 1), 'node_id': int(r['node_id'] or 0)})  # T-267i449
        out.append({'id': r['id'], 'node_id': r['node_id'], 'node_name': _wk_node_name(r['node_id']),
                    'status': r['status'], 'title': r['title'], 'extras': r['extras'] or '',
                    'items': items, 'updated_at': r['updated_at'] or ''})
    return {'week': week, 'level': level, 'parts': out}


@app.get('/api/weekly/items')
def weekly_items(report_id: int = 0, scope: int = 0, username: str = Depends(require_auth)):
    """T-263：按行 id 取本人周报内容（历史页回填草稿/查看指定行用；他人行仅管理员可读）"""
    row = _wk_report_row(report_id)
    if not row:
        raise HTTPException(404, '该周报记录不存在（或已删除）')
    if row['username'] != username and not is_admin(username):
        raise HTTPException(403, '仅可读取本人的周报内容')
    items = [dict(r) for r in dbq('''SELECT seq, category, board, item, progress, src_card, src_name, src_grp, src_label, src_chain, row_meta
                                     FROM weekly_report_items WHERE report_id=? ORDER BY seq''', (report_id,))]
    _wk_items_with_board(items)     # T-267i223：组员编辑表格【看板】列
    _wk_backfill_src_label(items, row['username'])   # T-267i366：老数据补「组名-姓名」
    _wk_apply_ctx_chains(items, row['username'], {'username': row['username'],
                                                  'role_key': row.get('role_key') or '',
                                                  'level': int(row.get('level') or 0),
                                                  'node_id': int(row.get('node_id') or 0)})  # T-267i440
    # T-267i367（用户 2026-12-11「打回进入编辑却是全量」）：编辑回填按**本记录所属小组**收口 ——
    #   历史遗留的跨组行（早前编辑把别组行一起存进同一份）不再跟着回到编辑区。
    if scope and int(row.get('node_id') or 0):
        _nid0 = int(row['node_id'])
        # T-267i453（用户 2026-12-18 17:15「打回的部分点击进去是空的」）：
        #   打回件节点可能是**部门/中心**（如 管理部打回），而周报行归属落在下级小组节点上 →
        #   精确相等会把全部行滤掉（编辑区空白）。改用 _wk_scope_node_ids 展开（小组=自身，部门/中心=自身+后代）；
        #   同时防御：若过滤后为空但原记录本身有行，保留原行（不能把打回内容清空）。
        _scope_ids = _wk_scope_node_ids([_nid0])
        _kept = [it for it in items
                 if _wk_row_target_node(it, row['username'], _nid0) in _scope_ids]
        if _kept or not items:
            items = _kept
    if (row['level'] or 0) == 1:
        _wk_items_with_dest(items, username, row['node_id'])   # T-267i228：组员【去向】列
    flows = [dict(r) for r in dbq('''SELECT reviewer, action, comment, created_at FROM weekly_report_flows
                                     WHERE report_id=? ORDER BY id DESC LIMIT 10''', (report_id,))]
    for _f in flows:
        _f['reviewer_label'] = _p_labels(_f.get('reviewer') or '')   # T-267i464：审核留痕显示 姓名（账号）
    _rep_out = dict(row)
    _rep_out['node_name'] = _wk_node_name(int(row.get('node_id') or 0))   # T-267i367：编辑头显示「（小组打回）」
    return {'report': _rep_out, 'items': items, 'flows': flows}


@app.post('/api/weekly/draft/delete')
def weekly_draft_delete(req: WeeklyRowDeleteReq, username: str = Depends(require_auth), request: Request = None):
    """T-263：删除本人的草稿/打回行（已提交/已审核/归档不可删；归档周只读）。按主键精确删除。"""
    row = _wk_report_row(req.report_id)
    if not row:
        raise HTTPException(404, '该周报记录不存在（或已删除）')
    if row['status'] == 'draft' and row['username'] != username:
        raise HTTPException(403, '草稿仅本人可见，不可由他人删除')
    if row['username'] != username and not is_admin(username):
        raise HTTPException(403, '仅可删除本人的周报草稿')
    if row['status'] not in ('draft', 'rejected'):
        raise HTTPException(409, '已提交/已审核/归档的周报不可删除')
    if _wk_week_archived(row['week']):
        raise HTTPException(409, '该周周报已归档，仅可查看')
    dbe('DELETE FROM weekly_report_items WHERE report_id=?', (req.report_id,))
    dbe('DELETE FROM weekly_report_flows WHERE report_id=?', (req.report_id,))
    dbe('DELETE FROM weekly_reports WHERE id=?', (req.report_id,))
    audit_log(username, client_ip(request), 'weekly_draft_delete', row['week'],
              f'删除草稿「{row["title"]}」（{row["status"]}）')
    return {'ok': True}


class WeeklyArchiveReq(BaseModel):
    week: str = ''
    role: str = ''


# ==================== T-267i92：周级流程（发布 / 整合 / 归档）骨架 ====================
# 用户口径（2026-12-03）：
#   · 审核链 = 组员→组长→部门文书→部门长→中心文书（中心文书=最后处理人）
#   · 【发布】【整合】【归档】是三个**独立能力**（不同于前面的审核流程），
#     **仅中心文书有编辑权力**；本轮只布流程骨架，业务动作后续单独制作。
#   · 三环节的顺序语义：发布 → 整合 → 归档（周级推进）。

WK_FLOW_STEPS = ['publish', 'integrate', 'archive']   # 环节顺序
WK_FLOW_STEP_NAME = {'publish': '发布', 'integrate': '整合', 'archive': '归档'}


def _wk_flow_map(week):
    """取某周三环节状态（缺失的补 pending）。"""
    out = {}
    for st in dbq('SELECT step, status, done_by, done_at, remark, updated_at FROM weekly_week_flow WHERE week=?', (week,)):
        out[st['step']] = dict(st)
    res = []
    for i, st in enumerate(WK_FLOW_STEPS, 1):
        r = out.get(st, {})
        res.append({
            'step': st, 'name': WK_FLOW_STEP_NAME.get(st, st), 'order': i,
            'status': r.get('status', 'pending'),
            'done_by': r.get('done_by', ''), 'done_at': r.get('done_at', ''),
            'remark': r.get('remark', ''), 'updated_at': r.get('updated_at', ''),
        })
    return res


def _wk_flow_archived(week):
    """归档环节是否已完成（复用 weekly_archive 周级标记）。"""
    return bool(dbq('SELECT week FROM weekly_archive WHERE week=?', (week,)))


@app.get('/api/weekly/flow')
def weekly_flow(week: str = '', role: str = '', username: str = Depends(require_auth)):
    """取某周的三环节（发布/整合/归档）状态——所有登录用户可读。
    T-267i92：骨架期只提供状态与留痕，业务动作后续按用户配置单独制作。"""
    week = _wk_norm_week(week or _wk_default_week())
    ctx = _weekly_context(username, role)
    steps = _wk_flow_map(week)
    # 归档环节状态与 weekly_archive 标记保持一致（归档是整周只读的最终态）
    if _wk_flow_archived(week):
        for st in steps:
            if st['step'] == 'archive' and st['status'] != 'done':
                st['status'] = 'done'
    can_edit = bool(ctx and ctx['role_key'] == 'center_clerk')
    return {'week': week, 'steps': steps, 'can_edit': can_edit,
            'archived': _wk_flow_archived(week)}


class WeeklyFlowActionReq(BaseModel):
    week: str = ''
    step: str = ''            # publish / integrate / archive
    role: str = ''
    remark: str = ''


@app.post('/api/weekly/flow/action')
def weekly_flow_action(req: WeeklyFlowActionReq, username: str = Depends(require_auth), request: Request = None):
    """推进某一周的流程环节——**仅中心文书**可写（用户口径：仅文书有编辑权力）。

    T-267i92 骨架期语义：
      · publish  发布：登记留痕（对外正式发布的具体规则待用户配置）
      · integrate 整合：登记留痕（整合的具体规则待用户配置）
      · archive  归档：**沿用既有【一键归档】**（整周封存只读，weekly_archive 标记）
    环节顺序：发布 → 整合 → 归档；前一环节未完成时不允许跳过后一环节。"""
    week = _wk_norm_week(req.week or _wk_default_week())
    ctx = _weekly_context(username, req.role)
    if not ctx or ctx['role_key'] != 'center_clerk':
        raise HTTPException(403, '仅中心文书可推进周报流程（发布/整合/归档）')
    step = (req.step or '').strip()
    if step not in WK_FLOW_STEPS:
        raise HTTPException(400, '流程环节不正确' % step)
    if _wk_flow_archived(week):
        raise HTTPException(409, '该周已归档，流程不可再推进')
    steps = {s['step']: s for s in _wk_flow_map(week)}
    # 顺序校验：前序环节必须已完成
    idx = WK_FLOW_STEPS.index(step)
    for prev in WK_FLOW_STEPS[:idx]:
        if steps.get(prev, {}).get('status') != 'done':
            raise HTTPException(400, '请先完成【%s】环节' % WK_FLOW_STEP_NAME.get(prev, prev))
    if step == 'archive':
        # 归档沿用既有逻辑（整周只读）
        dbe('INSERT OR REPLACE INTO weekly_archive (week, archived_at, archived_by) VALUES (?,?,?)',
            (week, _wk_now(), username))
        dbe("UPDATE weekly_reports SET status='archived', updated_at=? WHERE week=? AND status IN ('submitted','reviewed')",
            (_wk_now(), week))
        _wk_snapshot_week(week)   # T-267i360：归档即快照，后续人员/架构调整不影响历史
        audit_log(username, client_ip(request), 'weekly_archive', week, '流程环节：归档（整周封存）')
    else:
        # 发布 / 整合：骨架期仅登记状态与留痕（具体规则待用户配置后实现）
        dbe('''INSERT INTO weekly_week_flow (week, step, status, done_by, done_at, remark, updated_at)
               VALUES (?,?,'done',?,?,?,datetime('now','localtime'))
               ON CONFLICT(week, step) DO UPDATE SET
                 status='done', done_by=excluded.done_by, done_at=excluded.done_at,
                 remark=excluded.remark, updated_at=excluded.updated_at''',
            (week, step, username, _wk_now(), (req.remark or '')[:500]))
        audit_log(username, client_ip(request), 'weekly_flow_' + step, week,
                  '流程环节：%s（骨架登记）' % WK_FLOW_STEP_NAME.get(step, step))
    return {'ok': True, 'week': week, 'steps': _wk_flow_map(week),
            'archived': _wk_flow_archived(week)}


@app.post('/api/weekly/archive')
def weekly_archive_week(req: WeeklyArchiveReq, username: str = Depends(require_auth), request: Request = None):
    """T-263：一键归档当周（**仅中心文书**发起）——全周所有人的周报转归档态，后续 save/submit/review/
    unreview/remind/assemble/删除全部只读（weekly_archive 周级标记 + 行状态同步）。"""
    week = _wk_norm_week(req.week or _wk_default_week())
    ctx = _weekly_context(username, req.role)
    if not ctx or ctx['role_key'] != 'center_clerk':
        raise HTTPException(403, '仅中心文书可发起一键归档')
    if _wk_week_archived(week):
        raise HTTPException(409, '该周周报已归档，无需重复操作')
    dbe('INSERT OR REPLACE INTO weekly_archive (week, archived_at, archived_by) VALUES (?,?,?)',
        (week, _wk_now(), username))
    # T-263b：仅正式件（已提交/已审核）转归档；草稿/打回件保持真实状态（历史如实反映流程），
    # 归档周只读由 weekly_archive 周级标记统一保证
    dbe("UPDATE weekly_reports SET status='archived', updated_at=? WHERE week=? AND status IN ('submitted','reviewed')",
        (_wk_now(), week))
    _wk_snapshot_week(week)   # T-267i360：归档即快照
    audit_log(username, client_ip(request), 'weekly_archive', week, '一键归档当周全部周报（中心文书）')
    return {'ok': True, 'week': week}


@app.post('/api/weekly/history/delete')
def weekly_history_delete(req: WeeklyHistDeleteReq, username: str = Depends(require_auth), request: Request = None):
    """T-262：删除历史周报记录（**仅管理员**）。按主键 id 精确删除主行 + 内容行 + 审核留痕（D2 最小化）。"""
    if username != SUPER_ADMIN:
        raise HTTPException(403, '仅超级管理员可删除历史周报')
    row = _wk_report_row(req.report_id)
    if not row:
        raise HTTPException(404, '该周报记录不存在（或已删除）')
    if row['status'] == 'draft' and row['username'] != username:
        raise HTTPException(403, '草稿仅本人可见，不可由他人删除')
    if _wk_week_archived(row['week']):
        raise HTTPException(409, '该周周报已归档，仅可查看，不可删除')
    dbe('DELETE FROM weekly_report_items WHERE report_id=?', (req.report_id,))
    dbe('DELETE FROM weekly_report_flows WHERE report_id=?', (req.report_id,))
    dbe('DELETE FROM weekly_reports WHERE id=?', (req.report_id,))
    audit_log(username, client_ip(request), 'weekly_hist_delete', row['week'],
              f'删除历史周报 id={req.report_id}（{row["username"]} · {row["status"]}）')
    return {'ok': True}


@app.get('/api/weekly/todos')
def weekly_todos(week: str = '', username: str = Depends(require_auth)):
    """我的待办：被驳回的草稿 + 等我审核的下级周报"""
    week = _wk_norm_week(week or _wk_default_week())
    ctx = _weekly_context(username)
    mine = _wk_report_of(week, username)
    to_fill = []
    if mine and mine['status'] in ('draft', 'rejected'):
        rej = dbq("SELECT comment, created_at FROM weekly_report_flows WHERE report_id=? AND action IN ('reject','unreview')"
                  ' ORDER BY id DESC LIMIT 1', (mine['id'],))
        to_fill.append({'week': week, 'reason': '被驳回' if rej else '待提交',
                        'comment': rej[0]['comment'] if rej else ''})
    review = []
    if ctx:
        for c in _wk_children(username, ctx, week):
            if c['status'] == 'submitted':
                review.append({'name': c['name'], 'account': c['account'], 'role_name': c['role_name']})
    return {'week': week, 'to_fill': to_fill, 'review': review}

# ==================== 周报集成结束 ====================

# ==================== T-267i91：文本字段字数限制配置 ====================
# 权限：仅超级管理员（内置 admin 账号）——普通管理员（role=admin，如 dsy）亦无权限。
# 说明：字数限制是「全系统数据契约」，误配会影响所有人提交的内容，故收束到最高权限。

@app.get('/api/settings/text_limits/public')
def get_text_limits_public(username: str = Depends(require_auth)):
    """只读下发各字段的字数限制（供前端输入框提示/校验用）。
    仅返回 key→{max,min}，不含任何配置元数据；所有登录用户可读（这是输入提示所需）。"""
    cur = text_limit_stored_map()
    return {'limits': {k: {'max': v.get('max', 0), 'min': v.get('min', 0)}
                       for k, v in cur.items()}}


@app.get('/api/settings/text_limits')
def get_text_limits(username: str = Depends(require_super)):
    """读取全部文本字段的字数限制配置（超管）。"""
    cur = text_limit_stored_map()
    defaults = text_limit_defaults()
    meta = text_field_meta()
    fields = []
    for k, v in TEXT_FIELD_DEFS.items():
        name, module, dmax, dmin, storage = v[0], v[1], v[2], v[3], v[4]
        c = cur.get(k, {'max': dmax, 'min': dmin})
        m = meta.get(k, {})
        fields.append({
            'key': k, 'name': name, 'module': module,
            'page': m.get('page', ''), 'loc': m.get('loc', ''), 'hint': m.get('hint', ''),
            'max': c.get('max', 0), 'min': c.get('min', 0),
            'default_max': dmax, 'default_min': dmin,
            'storage': storage,
            'changed': c.get('max', 0) != dmax or c.get('min', 0) != dmin,
        })
    return {'fields': fields, 'ceiling': TEXT_LIMIT_CEILING}


class TextLimitItem(BaseModel):
    key: str
    max: int = 0
    min: int = 0


class TextLimitsReq(BaseModel):
    items: List[TextLimitItem] = []


@app.post('/api/settings/text_limits')
def set_text_limits(req: TextLimitsReq, username: str = Depends(require_super)):
    """保存文本字段字数限制（超管）。只覆盖请求中出现的字段，其余保持原值。"""
    if not req.items:
        raise HTTPException(400, '没有需要保存的配置')
    changed = 0
    for it in req.items:
        if it.key not in TEXT_FIELD_DEFS:
            raise HTTPException(400, '未知的字段：%s' % it.key)
        mx = int(it.max or 0)
        mn = int(it.min or 0)
        if mx < 0 or mn < 0:
            raise HTTPException(400, '%s：字数不能为负' % TEXT_FIELD_DEFS[it.key][0])
        if mx > TEXT_LIMIT_CEILING:
            raise HTTPException(400, '%s：上限 %d 超过系统允许的最大值 %d'
                                % (TEXT_FIELD_DEFS[it.key][0], mx, TEXT_LIMIT_CEILING))
        # T-267i102：mx=0 表示**无上限**，此时不应拿下限去比 ——
        #   否则 max=0/min=1 这类**合法默认组合**无法保存（用户设「无限制」必失败）。
        if mx and mn > mx:
            raise HTTPException(400, '%s：下限 %d 不能大于上限 %d'
                                % (TEXT_FIELD_DEFS[it.key][0], mn, mx))
        dbe("INSERT INTO text_field_limits (field_key, max_len, min_len, updated_by, updated_at) "
            "VALUES (?,?,?,?,datetime('now','localtime')) "
            "ON CONFLICT(field_key) DO UPDATE SET "
            "max_len=excluded.max_len, min_len=excluded.min_len, "
            "updated_by=excluded.updated_by, updated_at=excluded.updated_at",
             (it.key, mx, mn, username))
        changed += 1
    return {'ok': True, 'changed': changed}



# ---------------- 维度配置（T-267i395 2026-12-14 用户需求） ----------------
# 【更多 → 维度配置】：按界面（看板/板块/事项）独立维护维度字典。
# 当前仅开放「板块」的 类别(category) / 性质(nature)；看板与事项返回 supported=False。
# 权限：查看与常规维护（增加/隐藏/后续迭代）= 管理员 或 架构负责人；
#       删除 / 全盘迭代 = **仅管理员**。
def _can_config_dims(username: str) -> bool:
    """维度配置：**统一收束到管理员**（2026-12-14 用户「影响太大」）。

    含 增加/隐藏/改名/删除/全盘迭代 全部操作；架构负责人亦不再具备。
    读取（GET /api/dims）仍对所有登录用户开放 —— 前端筛选/下拉需要字典。
    """
    return bool(is_admin(username) or username == SUPER_ADMIN)


def _dims_payload():
    _ensure_dim_table()
    scopes = []
    for s in DIM_SCOPES:
        keys = DIM_KEYS.get(s) or {}
        scopes.append({
            'key': s, 'name': DIM_SCOPE_NAMES.get(s, s),
            'supported': bool(keys),
            'dims': [{'key': k, 'name': n,
                      'options': [{'id': o['id'], 'code': o['dim_code'] or '',
                                   'value': o['value'], 'hidden': bool(o['hidden'])}
                                  for o in _dim_all(s, k)]}
                     for k, n in keys.items()],
        })
    return {'scopes': scopes}


def _dim_target(scope: str, dim_key: str):
    """校验 scope/dim_key 是否已开放，返回维度中文名。"""
    if scope not in DIM_SCOPES:
        raise HTTPException(400, '未知的界面：%s' % scope)
    keys = DIM_KEYS.get(scope) or {}
    if not keys:
        raise HTTPException(400, '%s界面的维度配置暂未开放' % DIM_SCOPE_NAMES.get(scope, scope))
    if dim_key not in keys:
        raise HTTPException(400, '未知的维度：%s' % dim_key)
    return keys[dim_key]


@app.get('/api/dims')
def get_dims(username: str = Depends(require_auth)):
    """维度字典（各界面选项，含隐藏项）。"""
    return _dims_payload()


class DimAddReq(BaseModel):
    scope: str
    dim_key: str
    value: str


@app.post('/api/dims/add')
def dim_add(req: DimAddReq, username: str = Depends(require_writer), request: Request = None):
    """增加维度选项（管理员 / 架构负责人）。"""
    if not _can_config_dims(username):
        raise HTTPException(403, '仅管理员可配置维度')
    _dim_target(req.scope, req.dim_key)
    val = (req.value or '').strip()
    if not val:
        raise HTTPException(400, '维度名称不能为空')
    if len(val) > 40:
        raise HTTPException(400, '维度名称不能超过 40 个字符')
    if dbq('SELECT 1 FROM dim_options WHERE scope=? AND dim_key=? AND value=?',
           (req.scope, req.dim_key, val)):
        raise HTTPException(400, '该选项已存在')
    _ensure_dim_table()
    mx = dbq('SELECT IFNULL(MAX(sort),0) m FROM dim_options WHERE scope=? AND dim_key=?',
             (req.scope, req.dim_key))[0]['m']
    _code = _next_dim_code(req.scope, req.dim_key)   # T-267i398：维度编号（唯一、改名不变）
    dbe('''INSERT INTO dim_options (scope, dim_key, value, hidden, sort, created_at, created_by, dim_code)
           VALUES (?,?,?,0,?,?,?,?)''',
        (req.scope, req.dim_key, val, int(mx or 0) + 10,
         time.strftime('%Y-%m-%d %H:%M:%S'), username, _code))
    audit_log(username, client_ip(request), 'update',
              '维度 %s/%s' % (req.scope, req.dim_key), '增加选项：%s' % val, 'success')
    return {'ok': True, **_dims_payload()}


class DimToggleReq(BaseModel):
    hidden: int = 0


@app.post('/api/dims/{dim_id}/hidden')
def dim_set_hidden(dim_id: int, req: DimToggleReq,
                   username: str = Depends(require_writer), request: Request = None):
    """隐藏 / 显示选项（只影响筛选与下拉；**不改写已写入数据**）。"""
    if not _can_config_dims(username):
        raise HTTPException(403, '仅管理员可配置维度')
    row = dbq('SELECT scope, dim_key, value, hidden FROM dim_options WHERE id=?', (dim_id,))
    if not row:
        raise HTTPException(404, '选项不存在')
    to = 1 if req.hidden else 0
    dbe('UPDATE dim_options SET hidden=? WHERE id=?', (to, dim_id))
    audit_log(username, client_ip(request), 'update',
              '维度 %s/%s' % (row[0]['scope'], row[0]['dim_key']),
              '%s选项：%s' % ('隐藏' if to else '显示', row[0]['value']), 'success')
    return {'ok': True, **_dims_payload()}


class DimRenameReq(BaseModel):
    value: str
    global_iter: bool = False    # True = 全盘迭代（同步刷历史数据）；仅管理员


@app.post('/api/dims/{dim_id}/rename')
def dim_rename(dim_id: int, req: DimRenameReq,
               username: str = Depends(require_writer), request: Request = None):
    """改名。**维度编号（dim_code）不变** —— 改的是同一维度的名称，不产生新维度。

    后续迭代 = 只改字典名称（历史数据保持旧名，仍可原样保存/展示）；
    全盘迭代 = 同时刷 board_columns 与周报历史行（仅管理员）。
    """
    if not _can_config_dims(username):
        raise HTTPException(403, '仅管理员可配置维度')
    row = dbq('SELECT scope, dim_key, value, sort, dim_code FROM dim_options WHERE id=?', (dim_id,))
    if not row:
        raise HTTPException(404, '选项不存在')
    r = row[0]
    new = (req.value or '').strip()
    if not new:
        raise HTTPException(400, '维度名称不能为空')
    if len(new) > 40:
        raise HTTPException(400, '维度名称不能超过 40 个字符')
    if new == r['value']:
        return {'ok': True, **_dims_payload()}
    if dbq('SELECT 1 FROM dim_options WHERE scope=? AND dim_key=? AND value=?',
           (r['scope'], r['dim_key'], new)):
        raise HTTPException(400, '该名称已存在')
    kind = 'renamed'
    if req.global_iter:
        # T-267i399（用户 2026-12-14「全盘迭代风险过大」）：**独立收束到超级管理员**
        #   （仅内置 admin 账号；普通管理员 role='admin' 亦无权限）
        if username != SUPER_ADMIN:
            raise HTTPException(403, '「全盘迭代」仅超级管理员可用')
        # 只有板块维度落到业务表（category / nature 是 board_columns 的列）
        if r['scope'] == 'column' and r['dim_key'] in ('category', 'nature'):
            dbe('UPDATE board_columns SET %s=? WHERE %s=?' % (r['dim_key'], r['dim_key']),
                (new, r['value']))
            # T-267i397：周报工作台的历史行同样全盘迭代（否则周报仍按旧类别分组）
            if r['dim_key'] == 'category':
                dbe('UPDATE weekly_report_items SET category=? WHERE category=?', (new, r['value']))
        dbe('UPDATE dim_options SET value=? WHERE id=?', (new, dim_id))
        kind = 'global'
    else:
        # T-267i398（用户 2026-12-14）：后续迭代 = **原地改名**（同一 id / 同一维度编号），
        #   不再「隐藏旧值 + 追加新值」——否则每改一次就多出一个维度，唯一性被破坏。
        dbe('UPDATE dim_options SET value=? WHERE id=?', (new, dim_id))
    audit_log(username, client_ip(request), 'update',
              '维度 %s/%s' % (r['scope'], r['dim_key']),
              '改名：%s → %s（%s，维度编号 %s）' % (r['value'], new,
                                                '全盘迭代' if kind == 'global' else '后续迭代',
                                                r['dim_code'] or ''),
              'success')
    return {'ok': True, 'mode': kind, **_dims_payload()}


@app.delete('/api/dims/{dim_id}')
def dim_delete(dim_id: int, username: str = Depends(require_writer), request: Request = None):
    """删除选项（**仅管理员**）。只从字典移除，**不改写已写入数据**。"""
    if not (is_admin(username) or username == SUPER_ADMIN):
        raise HTTPException(403, '维度删除仅管理员可用')
    row = dbq('SELECT scope, dim_key, value FROM dim_options WHERE id=?', (dim_id,))
    if not row:
        raise HTTPException(404, '选项不存在')
    dbe('DELETE FROM dim_options WHERE id=?', (dim_id,))
    used = 0
    if row[0]['scope'] == 'column' and row[0]['dim_key'] in ('category', 'nature'):
        used = dbq('SELECT COUNT(*) c FROM board_columns WHERE %s=?' % row[0]['dim_key'],
                   (row[0]['value'],))[0]['c']
    audit_log(username, client_ip(request), 'delete',
              '维度 %s/%s' % (row[0]['scope'], row[0]['dim_key']),
              '删除选项：%s（存量 %d 条数据保留原值）' % (row[0]['value'], used), 'success')
    return {'ok': True, 'used': used, **_dims_payload()}


class DimOrderReq(BaseModel):
    scope: str
    dim_key: str
    ids: list = []


@app.post('/api/dims/sort')
def dim_sort(req: DimOrderReq, username: str = Depends(require_writer), request: Request = None):
    """T-267i454（用户 2026-12-18 17:29）：按勾选顺序重排维度选项（sort = 序号*10）。
    排序顺序作用于筛选框（CAT_OPTS/ATTR_OPTS）与周报撰写类别分组（_dimVisible 顺序）。"""
    if not _can_config_dims(username):
        raise HTTPException(403, '仅管理员可配置维度')
    dim_name = _dim_target(req.scope, req.dim_key)
    opts = _dim_all(req.scope, req.dim_key)
    exist = [o['id'] for o in opts]
    want = []
    for x in req.ids or []:
        try:
            i = int(x)
        except Exception:
            continue
        if i in exist and i not in want:
            want.append(i)
    if len(want) < 2:
        raise HTTPException(400, '请至少勾选两个选项再排序')
    order = want + [i for i in exist if i not in want]
    for k, i in enumerate(order):
        dbe('UPDATE dim_options SET sort=? WHERE id=? AND scope=? AND dim_key=?',
            (k * 10, i, req.scope, req.dim_key))
    audit_log(username, client_ip(request), 'update',
              '维度 %s/%s' % (req.scope, req.dim_key),
              '排序：%s' % ' → '.join(next((o['value'] for o in opts if o['id'] == i), str(i)) for i in order),
              'success')
    return {'ok': True, **_dims_payload()}


class DimMergeReq(BaseModel):
    scope: str
    dim_key: str
    ids: list = []


@app.post('/api/dims/merge')
def dim_merge(req: DimMergeReq, username: str = Depends(require_writer), request: Request = None):
    """T-267i454：维度合并（危险操作，前端必须二次确认）——
    把 ids[1:] 全部合并到 ids[0]（勾选的第一个选项）：
      · 业务数据改写：board_columns.category/nature、weekly_report_items.category → 目标值；
      · 被合并选项从维度字典删除；目标选项保留原 sort。"""
    if not _can_config_dims(username):
        raise HTTPException(403, '仅管理员可配置维度')
    dim_name = _dim_target(req.scope, req.dim_key)
    opts = _dim_all(req.scope, req.dim_key)
    by_id = {o['id']: o for o in opts}
    ids = []
    for x in req.ids or []:
        try:
            i = int(x)
        except Exception:
            continue
        if i in by_id and i not in ids:
            ids.append(i)
    if len(ids) < 2:
        raise HTTPException(400, '请至少勾选两个选项再合并')
    tgt = by_id[ids[0]]
    srcs = [by_id[i] for i in ids[1:]]
    src_vals = [o['value'] for o in srcs]
    tgt_val = tgt['value']
    ph = ','.join('?' * len(src_vals))
    affected = 0
    if req.scope == 'column' and req.dim_key in ('category', 'nature'):
        col = req.dim_key
        affected += dbq('SELECT COUNT(*) c FROM board_columns WHERE %s IN (%s)' % (col, ph),
                        tuple(src_vals))[0]['c']
        dbe('UPDATE board_columns SET %s=? WHERE %s IN (%s)' % (col, col, ph),
            (tgt_val,) + tuple(src_vals))
        if col == 'category':
            affected += dbq('SELECT COUNT(*) c FROM weekly_report_items WHERE category IN (%s)' % ph,
                            tuple(src_vals))[0]['c']
            dbe('UPDATE weekly_report_items SET category=? WHERE category IN (%s)' % ph,
                (tgt_val,) + tuple(src_vals))
    for o in srcs:
        dbe('DELETE FROM dim_options WHERE id=?', (o['id'],))
    audit_log(username, client_ip(request), 'update',
              '维度 %s/%s' % (req.scope, req.dim_key),
              '合并选项：%s → %s（影响 %d 条数据）' % ('、'.join(src_vals), tgt_val, affected), 'success')
    return {'ok': True, 'affected': affected, **_dims_payload()}


# ---------------- 启动初始化：确保数据表存在（含 workgroups 表） ----------------
try:
    from app.init_db import init_db
    init_db()
except Exception as e:
    print('WARN: init_db() 失败:', e)

try:
    _ensure_dim_table()
except Exception as e:
    print('WARN: 维度配置表初始化失败:', e)
