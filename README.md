# mapkey

扫网页源码里的地图 API Key（腾讯 / 高德 / 百度 / 天地图 / 谷歌），逐个调官方接口验证，
**只把能直接调通的写进 `result.csv`**。纯 Python 单文件，Windows / macOS / Linux 直接跑。

## 用法

```powershell
python mapkey.py --url example.com          # 单个目标
python mapkey.py -f url.txt                 # 批量，一行一个
```

`url.txt` 里协议、端口、路径**写不写都行**：

```
https://wb.zxwis.com
ws.m.strcw.cn
photo518.com
https://221.0.185.205:8443
61.182.88.214:6001
```

没写协议时：端口是 443/8443/9443 先试 https，其他先试 http，不通再换另一个协议。

## 输出

只写一个文件 `result.csv`，放在脚本同目录，追加写入，三列：

```csv
host,key,url
example.com,xxxxxxxxxxxxxxxxxxxxxxxx,https://api.map.baidu.com/place/v2/search?query=ATM%E6%9C%BA&region=%E5%8C%97%E4%BA%AC&output=json&ak=xxxxxxxxxxxxxxxxxxxxxxxx
```

| 列     | 说明                                                       |
| ------ | ---------------------------------------------------------- |
| `host` | 目标原样                                                   |
| `key`  | 提取到的 key / ak / tk                                     |
| `url`  | **key 已经填好、判定成功的接口地址，直接贴浏览器就能复现** |

只写 `VALID`：厂商接口真的返回成功（`status:0` / `infocode:10000`），能立刻消耗额度。
key 存在但受限、超配额、无效、网络失败，一律不写。



## 参数

都有默认值，一般不用给。

```
--url URL            单个目标，可重复
-f, --file url.txt   目标文件
--threads 10         并发数
--deep               再抓同主域 JS 找 key（Vue/React 打包站用）
--timeout 5          读取超时（秒）
--connect-timeout 3  连接超时（秒）
--host-timeout 20    单个目标整体截止（秒），到点放弃，防止个别站拖死整批
--retries 2          重试次数
--max-keys 10        每个页面最多验多少个候选 key
--proxy http://...   代理
--header "Cookie: a=1"
--ua "..."           自定义 UA
--verify-tls         校验证书（默认不校验，:8443 自签站别开）
```

## 说明

- 默认不校验证书，所以 8443 这类自签站也能扫。
- 每个 key 最多打 3 个接口，命中就停；只读检测，不刷接口、不批量消耗额度。
- 页面是纯前端渲染、key 在接口响应里才下发的，抓不到（`--deep` 只覆盖同主域 JS）。
- 仅用于已授权的资产自查。
