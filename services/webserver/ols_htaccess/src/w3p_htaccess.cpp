#include "htaccess_engine.hpp"
#include "ls.h"

#include <algorithm>
#include <chrono>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#define MNAME w3p_htaccess

extern "C" {
extern LSMODULE_EXPORT lsi_module_t MNAME;
}

namespace {

struct ModuleConfig {
    int cache_ttl_ms = 2000;
    int max_depth = 16;
};

struct SessionState {
    w3p::EvalResult eval;
    std::string uri;
    std::string file_path;
};

w3p::HtaccessCache* g_cache = nullptr;
w3p::BruteForceTracker* g_bf_tracker = nullptr;
ModuleConfig g_default_cfg;

enum ConfigKeyId {
    CK_CACHE_TTL = 1,
    CK_MAX_DEPTH = 2,
};

lsi_config_key_t s_config_keys[] = {
    { "htaccess_cache_ttl", CK_CACHE_TTL, LSI_CFG_SERVER | LSI_CFG_VHOST },
    { "htaccess_max_depth", CK_MAX_DEPTH, LSI_CFG_SERVER | LSI_CFG_VHOST },
    { nullptr, 0, 0 }
};

void* w3p_parse_config(module_param_info_t* params, int param_count,
                       void* initial_config, int /*level*/, const char* /*name*/) {
    ModuleConfig* base = static_cast<ModuleConfig*>(initial_config);
    ModuleConfig* cfg = new ModuleConfig(base ? *base : g_default_cfg);
    if (!params || param_count <= 0) {
        return cfg;
    }
    for (int i = 0; i < param_count; ++i) {
        if (!params[i].val || params[i].val_len == 0) continue;
        std::string val(params[i].val, params[i].val_len);
        uint16_t key_id = s_config_keys[params[i].key_index].id;
        if (key_id == CK_CACHE_TTL) {
            int v = std::atoi(val.c_str());
            if (v >= 0 && v <= 60000) cfg->cache_ttl_ms = v;
        } else if (key_id == CK_MAX_DEPTH) {
            int v = std::atoi(val.c_str());
            if (v >= 1 && v <= 32) cfg->max_depth = v;
        }
    }
    return cfg;
}

void w3p_free_config(void* cfg) {
    delete static_cast<ModuleConfig*>(cfg);
}

int w3p_release_session_data(void* data) {
    delete static_cast<SessionState*>(data);
    return 0;
}

int64_t now_epoch_ms() {
    auto now = std::chrono::steady_clock::now().time_since_epoch();
    return std::chrono::duration_cast<std::chrono::milliseconds>(now).count();
}

std::string derive_vhost_root(const std::string& doc_root) {
    std::string r = doc_root;
    while (r.size() > 1 && r.back() == '/') r.pop_back();
    const std::string laravel_suffix = "/public_html/public";
    const std::string std_suffix = "/public_html";
    if (r.size() > laravel_suffix.size() &&
        r.compare(r.size() - laravel_suffix.size(), laravel_suffix.size(), laravel_suffix) == 0) {
        return r.substr(0, r.size() - laravel_suffix.size());
    }
    if (r.size() > std_suffix.size() &&
        r.compare(r.size() - std_suffix.size(), std_suffix.size(), std_suffix) == 0) {
        return r.substr(0, r.size() - std_suffix.size());
    }
    return r;
}

std::string to_cgi_header_env_name(const std::string& header_name) {
    std::string out = "HTTP_";
    out.reserve(5 + header_name.size());
    for (char c : header_name) {
        if (c == '-') out.push_back('_');
        else out.push_back(static_cast<char>(std::toupper(static_cast<unsigned char>(c))));
    }
    return out;
}

int to_lsi_header_op(w3p::HeaderOp op) {
    switch (op) {
        case w3p::HeaderOp::SET: return LSI_HEADEROP_SET;
        case w3p::HeaderOp::SET_IF_EMPTY: return LSI_HEADEROP_SET;
        case w3p::HeaderOp::EDIT: return LSI_HEADEROP_SET;
        case w3p::HeaderOp::EDIT_ALL: return LSI_HEADEROP_SET;
        case w3p::HeaderOp::APPEND: return LSI_HEADEROP_APPEND;
        case w3p::HeaderOp::MERGE: return LSI_HEADEROP_MERGE;
        case w3p::HeaderOp::ADD: return LSI_HEADEROP_ADD;
        case w3p::HeaderOp::UNSET: return LSI_HEADEROP_SET;
    }
    return LSI_HEADEROP_SET;
}

int w3p_error_begin_process(const lsi_session_t* session) {
    if (!session) return -1;
    SessionState* st = static_cast<SessionState*>(g_api->get_module_data(session, &MNAME, LSI_DATA_HTTP));
    if (!st) return -1;

    g_api->set_status_code(session, st->eval.status_code);
    const std::string& body = st->eval.error_doc_inline;
    const char* ctype = (body.find('<') != std::string::npos) ? "text/html; charset=utf-8" : "text/plain; charset=utf-8";
    g_api->set_resp_header(session, LSI_RSPHDR_CONTENT_TYPE, nullptr, 0, ctype, static_cast<int>(std::strlen(ctype)), LSI_HEADEROP_SET);
    if (!body.empty()) {
        g_api->append_resp_body(session, body.c_str(), static_cast<int>(body.size()));
    }
    g_api->end_resp(session);
    return 0;
}

bool match_mime_rule(const std::string& content_type, const std::string& rule_mime) {
    if (content_type.empty() || rule_mime.empty()) return false;
    std::string ct = content_type;
    size_t semi = ct.find(';');
    if (semi != std::string::npos) ct = ct.substr(0, semi);
    while (!ct.empty() && std::isspace(static_cast<unsigned char>(ct.back()))) ct.pop_back();
    for (char& c : ct) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));

    if (ct == rule_mime) return true;
    size_t star = rule_mime.find("/*");
    if (star != std::string::npos && star + 2 == rule_mime.size()) {
        std::string prefix = rule_mime.substr(0, star + 1);
        return ct.compare(0, prefix.size(), prefix) == 0;
    }
    return false;
}

int w3p_uri_map_hook(lsi_param_t* param) {
    if (!param || !param->session || !g_cache) return LSI_OK;
    const lsi_session_t* session = param->session;

    char doc_root_buf[2048]{};
    int dr_len = g_api->get_req_var_by_id(session, LSI_VAR_DOC_ROOT, doc_root_buf, sizeof(doc_root_buf));
    if (dr_len <= 0) return LSI_OK;

    int uri_len = 0;
    const char* uri_ptr = g_api->get_req_uri(session, &uri_len);
    if (!uri_ptr || uri_len <= 0) return LSI_OK;

    w3p::RequestContext req;
    req.doc_root.assign(doc_root_buf, static_cast<size_t>(dr_len));
    req.vhost_root = derive_vhost_root(req.doc_root);
    req.uri.assign(uri_ptr, static_cast<size_t>(uri_len));

    char path_buf[4096]{};
    int path_len = g_api->get_file_path_by_uri(session, uri_ptr, uri_len, path_buf, sizeof(path_buf));
    if (path_len > 0) {
        req.file_path.assign(path_buf, static_cast<size_t>(path_len));
    } else {
        req.file_path = req.doc_root + req.uri;
    }

    char method_buf[32]{};
    int m_len = g_api->get_req_var_by_id(session, LSI_VAR_REQ_METHOD, method_buf, sizeof(method_buf));
    if (m_len > 0) req.method.assign(method_buf, static_cast<size_t>(m_len));

    int ip_len = 0;
    const char* ip_ptr = g_api->get_client_ip(session, &ip_len);
    if (ip_ptr && ip_len > 0) {
        req.client_ip.assign(ip_ptr, static_cast<size_t>(ip_len));
    } else {
        char ip_buf[128]{};
        int rlen = g_api->get_req_var_by_id(session, LSI_VAR_REMOTE_ADDR, ip_buf, sizeof(ip_buf));
        if (rlen > 0) req.client_ip.assign(ip_buf, static_cast<size_t>(rlen));
    }

    int qs_len = 0;
    const char* qs_ptr = g_api->get_req_query_string(session, &qs_len);
    if (qs_ptr && qs_len > 0) req.query_string.assign(qs_ptr, static_cast<size_t>(qs_len));

    auto fetch_hdr = [&](int hdr_id, std::string& out) {
        int hlen = 0;
        const char* p = g_api->get_req_header_by_id(session, hdr_id, &hlen);
        if (p && hlen > 0) out.assign(p, static_cast<size_t>(hlen));
    };
    fetch_hdr(LSI_HDR_HOST, req.host);
    fetch_hdr(LSI_HDR_USERAGENT, req.user_agent);
    fetch_hdr(LSI_HDR_REFERER, req.referer);
    fetch_hdr(LSI_HDR_AUTHORIZATION, req.authorization);

    int hcount = g_api->get_req_headers_count(session);
    if (hcount > 0 && hcount <= 128) {
        std::vector<struct iovec> keys(static_cast<size_t>(hcount));
        std::vector<struct iovec> vals(static_cast<size_t>(hcount));
        int got = g_api->get_req_headers(session, keys.data(), vals.data(), hcount);
        for (int i = 0; i < got; ++i) {
            if (keys[i].iov_base && keys[i].iov_len > 0 && vals[i].iov_base) {
                req.req_headers.emplace(
                    std::string(static_cast<const char*>(keys[i].iov_base), keys[i].iov_len),
                    std::string(static_cast<const char*>(vals[i].iov_base), vals[i].iov_len)
                );
            }
        }
    }

    ModuleConfig* cfg = static_cast<ModuleConfig*>(g_api->get_config(session, &MNAME));
    int max_depth = cfg ? cfg->max_depth : g_default_cfg.max_depth;

    w3p::EvalResult eval = w3p::evaluate_request(
        req, *g_cache, max_depth, now_epoch_ms(), g_bf_tracker, g_api->get_cur_time(nullptr));

    // Apply SetEnv / SetEnvIf / BrowserMatch / UnsetEnv
    for (const auto& op : eval.env_ops) {
        if (op.unset) {
            std::string rm = "!" + op.key;
            g_api->set_req_env(session, rm.c_str(), static_cast<unsigned int>(rm.size()), "", 0);
        } else {
            g_api->set_req_env(session, op.key.c_str(), static_cast<unsigned int>(op.key.size()),
                               op.value.c_str(), static_cast<int>(op.value.size()));
        }
    }

    // Apply RequestHeader set/setifempty/unset -> HTTP_* CGI env
    for (const auto& rh : eval.req_header_ops) {
        std::string env_key = to_cgi_header_env_name(rh.name);
        if (rh.op == w3p::HeaderOp::UNSET) {
            std::string rm = "!" + env_key;
            g_api->set_req_env(session, rm.c_str(), static_cast<unsigned int>(rm.size()), "", 0);
        } else {
            if (rh.op == w3p::HeaderOp::SET_IF_EMPTY) {
                int existing_len = 0;
                const char* existing = g_api->get_req_header(
                    session, rh.name.c_str(), static_cast<int>(rh.name.size()), &existing_len);
                if (existing && existing_len > 0) continue;
            }
            g_api->set_req_env(session, env_key.c_str(), static_cast<unsigned int>(env_key.size()),
                               rh.value.c_str(), static_cast<int>(rh.value.size()));
        }
    }

    if (eval.denied) {
        if (eval.retry_after > 0) {
            std::string ra = std::to_string(eval.retry_after);
            g_api->set_resp_header(session, LSI_RSPHDR_UNKNOWN, "Retry-After", 11,
                                   ra.c_str(), static_cast<int>(ra.size()), LSI_HEADEROP_SET);
        }
        if (!eval.redirect_location.empty()) {
            g_api->set_resp_header(session, LSI_RSPHDR_LOCATION, nullptr, 0,
                                   eval.redirect_location.c_str(),
                                   static_cast<int>(eval.redirect_location.size()),
                                   LSI_HEADEROP_SET);
            g_api->set_status_code(session, eval.status_code);
            return LSI_DENY;
        }
        if (!eval.www_authenticate.empty()) {
            g_api->set_resp_header(session, LSI_RSPHDR_WWW_AUTHENTICATE, nullptr, 0,
                                   eval.www_authenticate.c_str(),
                                   static_cast<int>(eval.www_authenticate.size()),
                                   LSI_HEADEROP_SET);
            g_api->set_status_code(session, 401);
            return LSI_DENY;
        }
        if (!eval.error_doc_inline.empty()) {
            SessionState* st = new SessionState();
            st->eval = std::move(eval);
            st->uri = std::move(req.uri);
            st->file_path = std::move(req.file_path);
            g_api->set_module_data(session, &MNAME, LSI_DATA_HTTP, st);
            int end_hkpt = LSI_HKPT_HTTP_END;
            g_api->enable_hook(session, &MNAME, 1, &end_hkpt, 1);
            if (g_api->register_req_handler(session, &MNAME, 0) == 0) {
                return LSI_OK;
            }
            g_api->set_status_code(session, st->eval.status_code);
            return LSI_DENY;
        }
        if (!eval.error_doc_target.empty()) {
            char sub_buf[8]{};
            int slen = g_api->get_req_var_by_id(session, LSI_VAR_IS_SUBREQ, sub_buf, sizeof(sub_buf));
            bool is_subreq = (slen > 0 && sub_buf[0] == '1');
            if (!is_subreq) {
                if (eval.error_doc_target.rfind("http://", 0) == 0 ||
                    eval.error_doc_target.rfind("https://", 0) == 0) {
                    g_api->set_resp_header(session, LSI_RSPHDR_LOCATION, nullptr, 0,
                                           eval.error_doc_target.c_str(),
                                           static_cast<int>(eval.error_doc_target.size()),
                                           LSI_HEADEROP_SET);
                    g_api->set_status_code(session, 302);
                    return LSI_DENY;
                }
                if (eval.error_doc_target[0] == '/' && eval.error_doc_target != req.uri) {
                    g_api->set_status_code(session, eval.status_code);
                    g_api->set_uri_qs(session, LSI_URL_REDIRECT_INTERNAL | LSI_URL_QS_NOCHANGE,
                                      eval.error_doc_target.c_str(),
                                      static_cast<int>(eval.error_doc_target.size()),
                                      nullptr, 0);
                    return LSI_OK;
                }
            }
        }
        g_api->set_status_code(session, eval.status_code);
        return LSI_DENY;
    }

    if (!eval.rewrite_uri.empty()) {
        g_api->set_uri_qs(session, LSI_URL_REWRITE | LSI_URL_QS_NOCHANGE,
                          eval.rewrite_uri.c_str(),
                          static_cast<int>(eval.rewrite_uri.size()),
                          nullptr, 0);
    }

    if (!eval.force_mime_type.empty()) {
        g_api->set_force_mime_type(session, eval.force_mime_type.c_str());
    }

    if (!eval.resp_header_ops.empty() || eval.expires_active == 1 || !eval.error_docs.empty()) {
        SessionState* st = new SessionState();
        st->eval = std::move(eval);
        st->uri = std::move(req.uri);
        st->file_path = std::move(req.file_path);
        g_api->set_module_data(session, &MNAME, LSI_DATA_HTTP, st);

        int hkpts[2] = { LSI_HKPT_RCVD_RESP_HEADER, LSI_HKPT_HTTP_END };
        g_api->enable_hook(session, &MNAME, 1, hkpts, 2);
    }

    return LSI_OK;
}

int w3p_resp_header_hook(lsi_param_t* param) {
    if (!param || !param->session) return LSI_OK;
    const lsi_session_t* session = param->session;

    SessionState* st = static_cast<SessionState*>(g_api->get_module_data(session, &MNAME, LSI_DATA_HTTP));
    if (!st) return LSI_OK;

    int status = g_api->get_status_code(session);
    bool is_success = (status >= 200 && status < 400);

    // ExpiresActive / ExpiresByType / ExpiresDefault
    if (st->eval.expires_active == 1 && is_success) {
        std::string content_type;
        struct iovec ct_iov[1] = {{ nullptr, 0 }};
        if (g_api->get_resp_header(session, LSI_RSPHDR_CONTENT_TYPE, nullptr, 0, ct_iov, 1) > 0 &&
            ct_iov[0].iov_base && ct_iov[0].iov_len > 0) {
            content_type.assign(static_cast<const char*>(ct_iov[0].iov_base), ct_iov[0].iov_len);
        } else {
            size_t dot = st->file_path.find_last_of('.');
            size_t slash = st->file_path.find_last_of('/');
            if (dot != std::string::npos && (slash == std::string::npos || dot > slash)) {
                const char* mime = g_api->get_mime_type_by_suffix(session, st->file_path.c_str() + dot + 1);
                if (mime) content_type = mime;
            }
        }

        bool matched = false;
        long long secs = 0;
        for (const auto& er : st->eval.expires_by_type) {
            if (match_mime_rule(content_type, er.mime_type)) {
                matched = true;
                secs = er.seconds;
            }
        }
        if (!matched && st->eval.has_expires_default) {
            matched = true;
            secs = st->eval.expires_default_seconds;
        }
        if (matched) {
            std::string cc = "max-age=" + std::to_string(secs);
            g_api->set_resp_header(session, LSI_RSPHDR_CACHE_CTRL, nullptr, 0,
                                   cc.c_str(), static_cast<int>(cc.size()), LSI_HEADEROP_SET);
            time_t exp_t = g_api->get_cur_time(nullptr) + static_cast<time_t>(secs);
            std::string exp_s = w3p::format_http_date(exp_t);
            g_api->set_resp_header(session, LSI_RSPHDR_EXPIRES, nullptr, 0,
                                   exp_s.c_str(), static_cast<int>(exp_s.size()), LSI_HEADEROP_SET);
        }
    }

    // Header [always|onsuccess] set|append|merge|add|unset
    for (const auto& hr : st->eval.resp_header_ops) {
        if (hr.condition == w3p::HeaderCondition::ONSUCCESS && !is_success) {
            continue;
        }
        if (hr.op == w3p::HeaderOp::UNSET) {
            g_api->remove_resp_header(session, LSI_RSPHDR_UNKNOWN,
                                      hr.name.c_str(), static_cast<int>(hr.name.size()));
        } else if (hr.op == w3p::HeaderOp::EDIT || hr.op == w3p::HeaderOp::EDIT_ALL) {
            if (!hr.edit_re) continue;
            unsigned int hid = g_api->get_resp_header_id(
                session, hr.name.c_str(), static_cast<int>(hr.name.size()));
            struct iovec hdr_iovs[16]{};
            int found = (hid < LSI_RSPHDR_UNKNOWN)
                ? g_api->get_resp_header(session, hid, nullptr, 0, hdr_iovs, 16)
                : g_api->get_resp_header(session, LSI_RSPHDR_UNKNOWN,
                                         hr.name.c_str(), static_cast<int>(hr.name.size()), hdr_iovs, 16);
            if (found <= 0) continue;
            bool global = (hr.op == w3p::HeaderOp::EDIT_ALL);
            std::vector<std::string> edited;
            edited.reserve(static_cast<size_t>(found));
            for (int idx = 0; idx < found; ++idx) {
                if (hdr_iovs[idx].iov_base && hdr_iovs[idx].iov_len > 0) {
                    std::string orig(static_cast<const char*>(hdr_iovs[idx].iov_base), hdr_iovs[idx].iov_len);
                    edited.push_back(hr.edit_re->replace(orig, hr.edit_replacement, global));
                }
            }
            for (size_t idx = 0; idx < edited.size(); ++idx) {
                int op = (idx == 0) ? LSI_HEADEROP_SET : LSI_HEADEROP_ADD;
                g_api->set_resp_header(session, LSI_RSPHDR_UNKNOWN,
                                       hr.name.c_str(), static_cast<int>(hr.name.size()),
                                       edited[idx].c_str(), static_cast<int>(edited[idx].size()),
                                       op);
            }
        } else {
            if (hr.op == w3p::HeaderOp::SET_IF_EMPTY) {
                unsigned int hid = g_api->get_resp_header_id(
                    session, hr.name.c_str(), static_cast<int>(hr.name.size()));
                struct iovec probe_iov[1] = {{ nullptr, 0 }};
                int found = (hid < LSI_RSPHDR_UNKNOWN)
                    ? g_api->get_resp_header(session, hid, nullptr, 0, probe_iov, 1)
                    : g_api->get_resp_header(session, LSI_RSPHDR_UNKNOWN,
                                             hr.name.c_str(), static_cast<int>(hr.name.size()), probe_iov, 1);
                if (found > 0) continue;
            }
            g_api->set_resp_header(session, LSI_RSPHDR_UNKNOWN,
                                   hr.name.c_str(), static_cast<int>(hr.name.size()),
                                   hr.value.c_str(), static_cast<int>(hr.value.size()),
                                   to_lsi_header_op(hr.op));
        }
    }

    return LSI_OK;
}

int w3p_http_end_hook(lsi_param_t* param) {
    if (!param || !param->session) return LSI_OK;
    g_api->free_module_data(param->session, &MNAME, LSI_DATA_HTTP, w3p_release_session_data);
    return LSI_OK;
}

int w3p_module_init(lsi_module_t* pModule) {
    ModuleConfig* srv_cfg = static_cast<ModuleConfig*>(g_api->get_config(nullptr, pModule));
    int ttl = srv_cfg ? srv_cfg->cache_ttl_ms : g_default_cfg.cache_ttl_ms;
    int depth = srv_cfg ? srv_cfg->max_depth : g_default_cfg.max_depth;
    if (!g_cache) {
        g_cache = new w3p::HtaccessCache(ttl, depth);
    }
    if (!g_bf_tracker) {
        g_bf_tracker = new w3p::BruteForceTracker();
    }
    g_api->init_module_data(pModule, w3p_release_session_data, LSI_DATA_HTTP);
    LSM_INF(pModule, nullptr, "[w3p_htaccess] Initialized (cache_ttl=%dms, max_depth=%d)\n", ttl, depth);
    return 0;
}

lsi_serverhook_t s_server_hooks[] = {
    { LSI_HKPT_URI_MAP,          w3p_uri_map_hook,     LSI_HOOK_NORMAL, LSI_FLAG_ENABLED },
    { LSI_HKPT_RCVD_RESP_HEADER, w3p_resp_header_hook, LSI_HOOK_NORMAL, 0 },
    { LSI_HKPT_HTTP_END,         w3p_http_end_hook,    LSI_HOOK_NORMAL, 0 },
    LSI_HOOK_END
};

lsi_confparser_t s_conf_parser = {
    w3p_parse_config,
    w3p_free_config,
    s_config_keys
};

lsi_reqhdlr_t s_error_handler = {
    w3p_error_begin_process,
    nullptr,
    nullptr,
    nullptr,
    nullptr,
    nullptr,
    nullptr
};

} // namespace

extern "C" {
LSMODULE_EXPORT lsi_module_t MNAME = {
    LSI_MODULE_SIGNATURE,
    w3p_module_init,
    &s_error_handler,
    &s_conf_parser,
    "w3p_htaccess 1.1.0",
    s_server_hooks,
    { 0 }
};
}
