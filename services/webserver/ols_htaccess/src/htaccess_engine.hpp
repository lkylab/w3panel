#ifndef W3P_HTACCESS_ENGINE_HPP
#define W3P_HTACCESS_ENGINE_HPP

#include <cstdint>
#include <ctime>
#include <memory>
#include <mutex>
#include <regex.h>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace w3p {

struct CompiledRegex {
    regex_t re{};
    bool valid = false;
    std::string pattern;
    bool icase = false;

    CompiledRegex() = default;
    ~CompiledRegex();
    CompiledRegex(const CompiledRegex&) = delete;
    CompiledRegex& operator=(const CompiledRegex&) = delete;
    CompiledRegex(CompiledRegex&& other) noexcept;
    CompiledRegex& operator=(CompiledRegex&& other) noexcept;

    bool compile(const std::string& pat, bool case_insensitive = false);
    bool match(const std::string& text) const;
    bool match_groups(const std::string& text, std::vector<std::string>& groups) const;
    std::string replace(const std::string& text, const std::string& replacement, bool global) const;
};

enum class HeaderOp {
    SET,
    SET_IF_EMPTY,
    APPEND,
    MERGE,
    ADD,
    UNSET,
    EDIT,
    EDIT_ALL,
};

enum class HeaderCondition {
    ONSUCCESS,
    ALWAYS,
};

struct HeaderRule {
    bool is_request = false;
    HeaderCondition condition = HeaderCondition::ONSUCCESS;
    HeaderOp op = HeaderOp::SET;
    std::string name;
    std::string value;
    std::shared_ptr<CompiledRegex> edit_re;
    std::string edit_replacement;
    std::string env_var;
    bool env_negated = false;
    std::string file_match;
    bool file_match_regex = false;
    std::shared_ptr<CompiledRegex> file_re;
};

struct RedirectRule {
    int status = 302;
    bool is_regex = false;
    std::string pattern;
    std::string target;
    std::shared_ptr<CompiledRegex> re;
};

struct IpRule {
    bool allow = true;
    bool all = false;
    std::string raw;
};

enum class OrderMode {
    NONE,
    ALLOW_DENY,
    DENY_ALLOW,
};

enum class AuthzGroupOp {
    ANY,
    ALL,
    NONE,
};

enum class AuthzItemKind {
    ALL_GRANTED,
    ALL_DENIED,
    IP,
    NOT_IP,
    VALID_USER,
    USER,
    GROUP,
    ENV,
    NOT_ENV,
};

struct AuthzItem {
    AuthzItemKind kind = AuthzItemKind::ALL_GRANTED;
    std::vector<std::string> values;
};

struct AuthzNode {
    AuthzGroupOp op = AuthzGroupOp::ANY;
    std::vector<AuthzItem> items;
    std::vector<std::shared_ptr<AuthzNode>> children;
};

struct AccessRuleSet {
    OrderMode order = OrderMode::NONE;
    std::vector<IpRule> allow_rules;
    std::vector<IpRule> deny_rules;

    bool has_require = false;
    std::shared_ptr<AuthzNode> authz_root;

    bool satisfy_any = false;
    bool has_method_limit = false;
    bool limit_except = false;
    std::vector<std::string> methods;

    std::string file_pattern;
    bool file_is_regex = false;
    std::shared_ptr<CompiledRegex> file_re;
};

struct AuthConfig {
    std::string auth_type;
    std::string auth_name;
    std::string auth_user_file;
    std::string auth_group_file;
    std::string base_dir;
};

struct ExpiresRule {
    bool is_default = false;
    std::string mime_type;
    long long seconds = 0;
    std::string file_match;
    bool file_match_regex = false;
    std::shared_ptr<CompiledRegex> file_re;
};

struct SetEnvRule {
    bool unset = false;
    std::string key;
    std::string value;
    std::string file_match;
    bool file_match_regex = false;
    std::shared_ptr<CompiledRegex> file_re;
};

struct SetEnvIfRule {
    std::string attribute;
    bool icase = false;
    std::shared_ptr<CompiledRegex> re;
    std::vector<SetEnvRule> actions;
};

struct ErrorDocRule {
    int status = 0;
    std::string target;
};

struct PhpDirective {
    bool is_admin = false;
    bool is_flag = false;
    std::string key;
    std::string value;
};

struct ForceTypeRule {
    std::string mime_type;
    std::string file_match;
    bool file_match_regex = false;
    std::shared_ptr<CompiledRegex> file_re;
};

struct AddTypeRule {
    std::string mime_type;
    std::string extension; // lowercase without leading dot
};

struct BruteForceConfig {
    bool enabled = false;
    bool has_enabled = false;
    int allowed_attempts = 10;
    int window_seconds = 300;
    int block_duration = 600;
    int action_status = 429;
    std::string method = "POST";
    std::vector<std::string> protected_paths;
    std::vector<IpRule> whitelist_ips;
    std::string file_pattern;
    bool file_is_regex = false;
    std::shared_ptr<CompiledRegex> file_re;
};

struct HtaccessFile {
    std::string dir_path;
    bool exists = false;
    time_t mtime_sec = 0;
    long mtime_nsec = 0;
    uint64_t size = 0;
    int64_t last_checked_ms = 0;

    std::vector<AccessRuleSet> access_blocks;
    AuthConfig auth;
    std::vector<RedirectRule> redirects;
    std::vector<HeaderRule> headers;
    int expires_active = -1; // -1 = inherit, 0 = off, 1 = on
    std::vector<ExpiresRule> expires_rules;
    std::vector<SetEnvRule> setenvs;
    std::vector<SetEnvIfRule> setenvifs;
    std::vector<ErrorDocRule> error_docs;
    std::vector<PhpDirective> php_directives;
    std::vector<BruteForceConfig> brute_force_rules;
    std::vector<ForceTypeRule> force_types;
    std::vector<AddTypeRule> add_types;
    int autoindex = -1; // -1 = inherit, 0 = -Indexes, 1 = +Indexes
    std::vector<std::string> directory_index;
};

struct RequestContext {
    std::string doc_root;
    std::string vhost_root;
    std::string uri;
    std::string query_string;
    std::string file_path;
    std::string method = "GET";
    std::string client_ip;
    std::string host;
    std::string user_agent;
    std::string referer;
    std::string authorization;
    std::unordered_map<std::string, std::string> req_headers;
};

struct EvalResult {
    bool denied = false;
    int status_code = 200;
    int retry_after = 0;
    std::string www_authenticate;
    std::string redirect_location;
    std::string error_doc_target;
    std::string error_doc_inline;
    std::string rewrite_uri;
    std::string force_mime_type;

    std::vector<SetEnvRule> env_ops;
    std::vector<HeaderRule> req_header_ops;
    std::vector<HeaderRule> resp_header_ops;

    int expires_active = 0;
    bool has_expires_default = false;
    long long expires_default_seconds = 0;
    std::vector<ExpiresRule> expires_by_type;
    std::vector<ErrorDocRule> error_docs;
    std::vector<PhpDirective> php_directives;
};

class BruteForceTracker {
public:
    BruteForceTracker();
    ~BruteForceTracker();
    BruteForceTracker(const BruteForceTracker&) = delete;
    BruteForceTracker& operator=(const BruteForceTracker&) = delete;

    bool check_and_record(const std::string& scope_key,
                          const std::string& client_ip,
                          int allowed_attempts,
                          int window_seconds,
                          int block_duration,
                          time_t now_sec,
                          int& out_retry_after);
    void clear();

private:
    struct Slot;
    Slot* slots_ = nullptr;
    size_t num_slots_ = 0;
    bool is_mmap_ = false;
};

class HtaccessCache {
public:
    explicit HtaccessCache(int ttl_ms = 2000, int max_depth = 16);

    std::shared_ptr<const HtaccessFile> get_dir_rules(const std::string& dir_path, int64_t now_ms);
    void clear();

private:
    int ttl_ms_;
    int max_depth_;
    std::mutex mu_;
    std::unordered_map<std::string, std::shared_ptr<HtaccessFile>> entries_;
};

// Parse raw .htaccess text into an HtaccessFile AST (public for unit testing)
HtaccessFile parse_htaccess_content(const std::string& content, const std::string& dir_path);

// Evaluate merged .htaccess rules from doc_root down to target directory
EvalResult evaluate_request(const RequestContext& req,
                          HtaccessCache& cache,
                          int max_depth = 16,
                          int64_t now_ms = 0,
                          BruteForceTracker* bf_tracker = nullptr,
                          time_t now_sec = 0);

// Helpers exposed for unit testing
bool match_ip_cidr(const std::string& client_ip, const std::string& rule_ip_cidr);
bool verify_htpasswd_file(const std::string& htpasswd_path,
                          const std::string& username,
                          const std::string& password,
                          const std::string& allowed_root);
bool verify_htgroup_file(const std::string& htgroup_path,
                         const std::string& username,
                         const std::vector<std::string>& required_groups,
                         const std::string& allowed_root);
bool verify_password_hash(const std::string& password, const std::string& hash);
bool decode_basic_auth(const std::string& header, std::string& out_user, std::string& out_pass);
bool parse_expires_spec(const std::string& spec, long long& out_seconds);
std::string resolve_confined_path(const std::string& path, const std::string& base_dir, const std::string& allowed_root);
std::string format_http_date(time_t t);

} // namespace w3p

#endif // W3P_HTACCESS_ENGINE_HPP
