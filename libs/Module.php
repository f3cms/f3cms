<?php

namespace F3CMS;

/**
 * Architecture Purpose
 * - Module is the shared entry-layer utility base in the FORKS libs layer. It provides
 *   low-level request normalization, escaping, language/device lookup, slug shaping,
 *   and class-path shifting without becoming the owner of entity truth or business
 *   coordination.
 *
 * Design Intent
 * - This class exists to hold thin cross-module helpers that are genuinely runtime or
 *   transport oriented. It should not absorb Feed persistence ownership, Reaction
 *   orchestration, or module-owned validation/business judgment just because many
 *   modules call through it.
 *
 * Strict Constraints
 * - Module is not a generic dumping ground. Do not move entity-specific payload rules,
 *   writeback decisions, or owner-side duty judgment into this class.
 * - If convenience conflicts with owner boundary, keep the boundary and leave the
 *   module-specific logic with the owning module, Kit, Feed, or Outfit layer.
 *
 * Porting Guidelines
 * - In .NET or Go, map this class to a narrow shared utility/runtime surface only.
 *   Preserve request/input normalization and environment lookups here, but keep owner
 *   modules responsible for business coordination and persistence truth.
 */

class Module
{
    /**
     * 安全優化版 _escape：支援鍵名過濾、空字元清除與遞迴深度限制
     *
     * @param mixed $array       - 待過濾之字串、陣列或純量
     * @param bool  $quote       - 是否由 PDO 加上引號並跳脫 (若走預編譯查詢建議為 false)
     * @param int   $depth       - 內部遞迴深度計數器 (外部呼叫保持預設)
     * @param int   $maxDepth    - 最大允許遞迴深度 (防止 DoS 攻擊)
     *
     * @return mixed
     */
    protected static function _escape($array, $quote = true, $depth = 0, $maxDepth = 10)
    {
        if ($depth > $maxDepth) {
            self::_requestError(400, 'Request data exceeds the maximum nesting depth.');
        }

        if (is_array($array)) {
            $cleanedArray = [];

            foreach ($array as $k => $v) {
                // 2. 【修補死穴】：嚴格消毒陣列鍵名 (Key Sanitization)
                // 僅允許英數字、底線、減號與點號，移除引號、反斜線、空白等潛在 SQL/XSS 注入字元
                $cleanKey = is_string($k) ? preg_replace('/[^a-zA-Z0-9_\-\.]/', '', $k) : $k;

                // 若過濾後鍵名變為空字串，直接略過該無效/惡意鍵值對
                if ($cleanKey === '' && $cleanKey !== 0 && $cleanKey !== '0') {
                    continue;
                }

                if (array_key_exists($cleanKey, $cleanedArray)) {
                    self::_requestError(400, 'Request data contains conflicting field names.');
                }

                if (is_array($v)) {
                    // 遞迴調用並遞增深度
                    $cleanedArray[$cleanKey] = self::_escape($v, $quote, $depth + 1, $maxDepth);
                } elseif (is_string($v)) {
                    $cleanedArray[$cleanKey] = self::_escapeStringValue($v, $cleanKey, $quote);
                } else {
                    // 保留 int, float, bool, null 等原生純量型態，避免無謂轉型破壞業務邏輯
                    $cleanedArray[$cleanKey] = $v;
                }
            }

            return $cleanedArray;
        }

        if (is_string($array)) {
            return self::_escapeStringValue($array, '', $quote);
        }

        // 非陣列且非字串（如 int, float, bool）直接返回原值
        return $array;
    }

    /**
     * 單一字串值之消毒與跳脫輔助函式
     *
     * @param string $v
     * @param string $keyName
     * @param bool   $quote
     * @return string
     */
    private static function _escapeStringValue($v, $keyName = '', $quote = true)
    {
        // 3. 【移除空字元】：防禦 Null Byte 截斷攻擊 (%00)
        $cleanStr = str_replace(chr(0), '', $v);

        // 4. 【分流處理】：富文本內容 (content) 使用 Purifier，其餘走輕量 XSS 防護
        if ('content' === $keyName) {
            $purified = PFHelper::getInstance()->purify(html_entity_decode($cleanStr, ENT_QUOTES | ENT_HTML5, 'UTF-8'));

            return ($quote) ? self::_safePdoQuote($purified) : self::_mres($purified, false);
        }

        // 一般字串先通過自訂 XSS 防護 (若方法存在)
        if (method_exists(self::class, 'protectedXss2')) {
            $xssCleaned = self::protectedXss2($cleanStr);
        } else {
            $xssCleaned = $cleanStr;
        }

        // 5. 【SQL 安全處理】：依據 $quote 旗標決定是否由 PDO 封裝引號
        if ($quote) {
            return self::_safePdoQuote($xssCleaned);
        }

        return self::_mres($xssCleaned);
    }

    /**
     * 安全 PDO Quote 包裝 (具備連線失效防呆)
     *
     * @param string $str
     * @return string
     */
    private static function _safePdoQuote($str)
    {
        try {
            if (function_exists('mh') && mh() instanceof \PDO) {
                return mh()->quote($str);
            }
        } catch (\Throwable $e) {
            // 資料庫連線異常時，優雅降級為安全跳脫引號
        }

        return "'" . addslashes($str) . "'";
    }

    /**
     * Architecture Role
     * - Applies the low-level string escaping variant used by Module when transport data
     *   needs DB-oriented escaping semantics.
     *
     * Strict Constraints
     * - This remains a thin escaping primitive; it should not expand into a substitute
     *   for owner-side persistence logic or query ownership.
     *
     * Porting Note
     * - Keep this only as a compatibility escape helper if target runtimes still need the
     *   same legacy string handling semantics.
     */
    static protected function _mres($param, $quote = true, $only_for_mssql = false)
    {
        // if(is_array($param))
        //     return array_map(__METHOD__, $param);

        if ($only_for_mssql && !empty($param) && is_string($param)) {
            if ($quote) {
                return str_replace(['\\', "\0", "'", '"', "\x1a"], ['\\\\', '\\0', "\\'", '\\"', '\\Z'], $param);
            } else {
                return str_replace(['\\', "\0", "\x1a"], ['\\\\', '\\0', '\\Z'], $param);
            }
        }

        return $param;
    }

    /**
     * @param $str
     */
    final static function protectedXss($str)
    {
        return htmlentities($str, ENT_QUOTES, 'UTF-8');
    }

    final static function protectedXss2($str)
    {
        return filter_var($str, FILTER_SANITIZE_SPECIAL_CHARS);
    }

    /**
     * Architecture Role
     * - Resolves the shifted FORKS class name for a target layer/module prefix.
     *
     * Strict Constraints
     * - Class-path shifting belongs to shared runtime/autoload support; it must not grow
     *   into an owner-side coordination registry.
     *
     * Porting Note
     * - Preserve this as a narrow naming/path translation helper if future ports keep the
     *   same layer-shift convention.
     */
    public static function _shift($name, $target)
    {
        $name = str_replace(['F3CMS\\', '\\'], ['', ''], $name);

        [$type, $className] = preg_split('/(?<=[fork])(?=[A-Z])/', $name);

        return '\\F3CMS\\' . \F3CMS_Autoloader::getPrefix()[$target] . $className;
    }

    /**
     * Architecture Role
     * - Normalizes inbound request payloads from body/post/get/request sources into
     *   one escaped transport payload.
     *
     * Strict Constraints
     * - Request normalization is shared entry-layer logic only; owner modules still own
     *   request interpretation, validation, and business branching.
     *
     * Porting Note
     * - Keep this as the canonical request payload collector for legacy entry flows.
     */
    public static function _getReq()
    {
        $rtn = [];
        $contentType = strtolower(trim(explode(';', $_SERVER['CONTENT_TYPE'] ?? '', 2)[0]));
        $str = f3()->get('BODY');
        if (($str === null || $str === '') && $contentType !== 'multipart/form-data') {
            $str = file_get_contents('php://input');
            if ($str === false) {
                self::_requestError(400, 'Unable to read request body.');
            }
        }

        $hasBody = is_string($str) && $str !== '';
        $jsonBody = $contentType === 'application/json'
            || ($hasBody && in_array($contentType, ['', 'application/x-www-form-urlencoded'], true)
                && str_starts_with(ltrim($str), '{'));

        if ($hasBody && $jsonBody) {
            try {
                $rtn = json_decode($str, true, 12, JSON_BIGINT_AS_STRING | JSON_THROW_ON_ERROR);
            } catch (\JsonException $e) {
                self::_requestError(400, 'Invalid JSON request body.');
            }
            if (!str_starts_with(ltrim($str), '{') || !is_array($rtn)) {
                self::_requestError(400, 'JSON request body must be an object.');
            }
        } elseif ($hasBody && !in_array($contentType, ['', 'application/x-www-form-urlencoded', 'multipart/form-data'], true)) {
            self::_requestError(415, 'Unsupported request content type.');
        } elseif ($contentType === 'application/x-www-form-urlencoded' || $contentType === 'multipart/form-data') {
            $rtn = f3()->get('POST');
            if (empty($rtn) && $hasBody && $contentType === 'application/x-www-form-urlencoded') {
                parse_str($str, $rtn);
            }
        } elseif ($hasBody && 1 == f3()->get('isCORS')) {
            parse_str($str, $rtn);
        }

        if (empty($rtn)) {
            $rtn = f3()->get('POST');
        }

        if (empty($rtn)) {
            $rtn = f3()->get('GET');
        }

        if (empty($rtn)) {
            $rtn = f3()->get('REQUEST');
        }

        return self::_escape($rtn, false);
    }

    private static function _requestError($status, $message)
    {
        f3()->error($status, $message);
        throw new \RuntimeException($message, $status);
    }

    /**
     * Architecture Role
     * - Resolves the active language from runtime environment, request headers, cookies,
     *   and explicit overrides.
     *
     * Strict Constraints
     * - Language resolution is a shared environment/context concern; it should not absorb
     *   module-specific locale policy beyond selecting among accepted languages.
     *
     * Porting Note
     * - Preserve this as the shared runtime language resolver for entry-layer code.
     */
    public static function _lang($args = [])
    {
        $acceptLang = f3()->get('acceptLang');
        if (1 == count($acceptLang)) {
            return f3()->get('defaultLang');
        } elseif (isset($_SERVER['HTTP_X_BACKEND_LANG'])) {
            $lang = $_SERVER['HTTP_X_BACKEND_LANG'];
            if (!in_array($lang, $acceptLang)) {
                $lang = f3()->get('defaultLang');
            }

            return $lang;
        } else {
            if (!f3()->exists('lang') || !empty($args)) {
                $lang = f3()->get('defaultLang');

                if (f3()->exists('COOKIE.user_lang')) {
                    $lang = f3()->get('COOKIE.user_lang');
                }

                if (isset($_SERVER['HTTP_CUSTOMER_LANG'])) {
                    $lang = $_SERVER['HTTP_CUSTOMER_LANG'];
                }

                if (!empty($args) && !empty($args['lang'])) {
                    $lang = $args['lang'];
                }

                if (f3()->exists('REQUEST.lang') && !empty(f3()->get('REQUEST.lang'))) {
                    $lang = f3()->get('REQUEST.lang');
                }

                if (!in_array($lang, $acceptLang)) {
                    $lang = f3()->get('defaultLang');
                }

                f3()->set('lang', $lang);
            }
        }

        return f3()->get('lang');
    }

    /**
     * Architecture Role
     * - Detects and caches a coarse mobile-device classification from the current user
     *   agent string.
     *
     * Strict Constraints
     * - Device detection is shared request-context logic only; it must not become a
     *   proxy for module-owned presentation or business policy.
     *
     * Porting Note
     * - Preserve this as a thin request-context device helper if equivalent behavior is
     *   still required in target runtimes.
     */
    public static function _mobile_user_agent()
    {
        if (!f3()->exists('device')) {
            $device = 'unknown';

            if (stristr($_SERVER['HTTP_USER_AGENT'], 'ipad')) {
                $device = 'ipad';
            } elseif (stristr($_SERVER['HTTP_USER_AGENT'], 'iphone') || strstr($_SERVER['HTTP_USER_AGENT'], 'iphone')) {
                $device = 'iphone';
            } elseif (stristr($_SERVER['HTTP_USER_AGENT'], 'blackberry')) {
                $device = 'blackberry';
            } elseif (stristr($_SERVER['HTTP_USER_AGENT'], 'android')) {
                $device = 'android';
            }

            f3()->set('device', $device);
        } else {
            $device = f3()->get('device');
        }

        return $device;
    }

    /**
     * Architecture Role
     * - Converts free-form text into Module's canonical slug shape for shared URL/path
     *   usage.
     *
     * Strict Constraints
     * - Slug shaping here is a generic formatting helper; owner modules still decide when
     *   a slug is valid or unique for entity persistence.
     *
     * Porting Note
     * - Preserve this as the shared slug-formatting helper for paths and identifiers.
     */
    public static function _slugify($text)
    {
        $text = str_replace('//', '/', $text);
        $text = str_replace(' ', '-', $text);

        // Replace non-letter or digit characters with '-'.
        $text = preg_replace('~[^\\pL\d%/-]+~u', '-', $text);
        $text = preg_replace('~[^\\pL\\d%/-]+~u', '-', $text);

        // Trim and convert to lowercase.
        $text = trim($text, '-');
        $text = strtolower($text);

        // URL encode the slug.
        $text = urlencode($text);

        return $text;
    }

    /**
     * Architecture Role
     * - Resolves whether a FORKS class/module path exists on disk using the project's
     *   autoload naming convention.
     *
     * Strict Constraints
     * - Existence checks here stay at the runtime/autoload layer; they must not become a
     *   generalized module discovery or ownership-routing system.
     *
     * Porting Note
     * - Preserve this as a compatibility helper only if future ports still depend on the
     *   same class-to-file naming convention.
     */
    public static function _exists($pClassName)
    {
        $className = ltrim($pClassName, '\\');
        $fileName  = '';
        $namespace = '';

        if ($lastNsPos = strrpos($className, '\\')) {
            $namespace = substr($className, 0, $lastNsPos);
            $className = substr($className, $lastNsPos + 1);
            $fileName  = str_replace('\\', DIRECTORY_SEPARATOR, $namespace) . DIRECTORY_SEPARATOR;
        }

        [$type, $moduleName] = preg_split('/(?<=[fork])(?=[A-Z])/', $className);

        if (null !== $moduleName) {
            $fileName .= str_replace('_', DIRECTORY_SEPARATOR, $moduleName) . DIRECTORY_SEPARATOR . \F3CMS_Autoloader::getType()[$type] . '.php';

            $fileName = str_replace('libs', 'modules', __DIR__) . str_replace('F3CMS', '', $fileName);

            if (false === file_exists($fileName)) {
                $fileName = str_replace('/f3cms', '', $fileName);
            }
        } else {
            $fileName .= str_replace('_', DIRECTORY_SEPARATOR, $type) . '.php';
            $fileName = __DIR__ . str_replace('F3CMS', '', $fileName);
        }

        if ((false === file_exists($fileName)) || (false === is_readable($fileName))) {
            return false;
        }

        return true;
    }
}
