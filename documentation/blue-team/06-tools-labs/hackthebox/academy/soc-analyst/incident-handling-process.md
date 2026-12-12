# Incident Handling Process

> **Nguồn:** Bản ghi chép tóm tắt, dịch sát nghĩa từ 11 section của module HTB Academy do người học cung cấp. Thuật ngữ chuyên ngành và các chỉ dấu kỹ thuật được giữ nguyên khi cần thiết. Đây không phải bản dịch nguyên văn đầy đủ.
>
> **Phạm vi:** Nội dung của từng section được giữ riêng theo thứ tự. Những điểm cần kiểm tra về độ chính xác được ghi tại cuối tài liệu, không tự ý thay đổi tình huống lab.

## Mục tiêu học

- Hiểu khái niệm **Event**, **Incident**, **Incident Handling** và phạm vi của công tác ứng phó sự cố.
- Nhận diện các giai đoạn trong **Cyber Kill Chain**, vận dụng **MITRE ATT&CK** và **Pyramid of Pain** để phân tích hành vi đối tượng tấn công.
- Nắm quy trình **Preparation → Detection & Analysis → Containment, Eradication & Recovery → Post-Incident Activity** theo mô hình được trình bày trong bài học.
- Biết cách thực hiện **Initial Triage**, xây dựng **Incident Timeline**, mở rộng điều tra bằng **IOC**, thu thập và bảo toàn bằng chứng.
- Hiểu cách quản lý cảnh báo, hồ sơ sự cố và các công việc điều tra bằng **TheHive**.
- Áp dụng quy trình vào tình huống **Insight Nexus** và bài **Skills Assessment**.

## Kiến thức

### 1. Incident Handling

#### Khái niệm và phạm vi

- **Event:** Một hoạt động/sự kiện xảy ra trong hệ thống hoặc mạng; ví dụ người dùng gửi email, thao tác chuột hoặc firewall cho phép kết nối.
- **Incident:** Sự kiện gây hậu quả bất lợi. Không phải mọi event đều là một **security incident**. Một số sự cố có thể bắt nguồn từ hành vi trái phép, lỗi hệ thống hoặc tình huống làm gián đoạn hoạt động. Việc phân loại cần dựa trên tiêu chí và bối cảnh của tổ chức.
- **Incident Handling (IH):** Tập hợp các quy trình được xác định rõ để quản lý và ứng phó sự cố bảo mật trong môi trường máy tính hoặc mạng.
- Mục tiêu là hạn chế tác động đến **Confidentiality, Integrity, Availability (CIA)**, giảm thiểu thất thoát dữ liệu và gián đoạn dịch vụ; khôi phục hoạt động kinh doanh có kiểm soát.
- Có thể triển khai đội ngũ nội bộ hoặc thuê dịch vụ bên ngoài. **Incident Manager** chịu trách nhiệm điều phối nguồn lực, tiến độ và thông tin liên lạc theo thẩm quyền được giao.
- Một event đáng ngờ có thể chưa đủ thông tin để kết luận; cần **Initial Investigation** trước khi xác nhận và đánh giá mức độ nghiêm trọng.

#### Các tình huống được nêu trong tài liệu

| Nhóm nguyên nhân | Ví dụ | Bài học chính |
| --- | --- | --- |
| Leaked Credentials | Colonial Pipeline | Tài khoản VPN và việc thiếu MFA có thể tạo điều kiện cho truy cập trái phép. |
| Default/Weak Credentials | Mirai; LogicMonitor | Mật khẩu mặc định hoặc yếu làm tăng nguy cơ chiếm quyền. |
| Outdated/Unpatched Systems | Equifax; WannaCry | Hệ thống chậm cập nhật bản vá có thể bị khai thác trên diện rộng. |
| Insider Threat | Cash App / Block | Quyền truy cập và giám sát tài khoản sau thay đổi nhân sự rất quan trọng. |
| Phishing / Social Engineering | Twitter 2020; ví dụ kiểm thử Evil Twin | Kẻ tấn công có thể lợi dụng con người hoặc môi trường xác thực. |
| Supply-Chain Attack | SolarWinds Orion | Cần đánh giá rủi ro chuỗi cung ứng và nguồn cập nhật phần mềm. |

#### Giá trị của báo cáo sự cố

- Báo cáo **incident-specific** mô tả một sự cố cụ thể: diễn biến, điểm vào, kỹ thuật, bằng chứng, tác động và khuyến nghị; ví dụ **The DFIR Report** về Confluence/LockBit.
- Báo cáo **global incident-response** tổng hợp dữ liệu nhiều sự cố để nhận diện xu hướng và đưa ra khuyến nghị, ví dụ báo cáo **Unit 42 2025**.
- Khi mô tả sự cố, có thể dùng **Cyber Kill Chain** và **MITRE ATT&CK** để tổ chức và ánh xạ hành vi, nhưng không giả định mọi hoạt động phải tuân theo trình tự cứng.
- Tình huống xuyên suốt module là **Insight Nexus**, nơi hai nhóm threat actor có hoạt động đồng thời trong cùng môi trường.

### 2. Cyber Kill Chain

#### Bảy giai đoạn

| Giai đoạn | Ý nghĩa |
| --- | --- |
| **Reconnaissance (Recon)** | Thu thập thông tin mục tiêu qua nguồn công khai (**Passive Recon**) hoặc hoạt động quét, kiểm tra chủ động (**Active Recon**). |
| **Weaponization** | Chuẩn bị exploit, malware hoặc payload phù hợp với mục tiêu. |
| **Delivery** | Đưa payload hoặc đường dẫn độc hại tới nạn nhân, chẳng hạn email, website, social engineering hoặc thiết bị lưu trữ. |
| **Exploitation** | Kích hoạt khai thác hoặc payload để thực thi mã, giành quyền truy cập. |
| **Installation** | Cài đặt thành phần độc hại, ví dụ **dropper**, **backdoor**, **rootkit** hoặc cơ chế duy trì truy cập. |
| **Command and Control (C2)** | Thiết lập kênh để điều khiển máy bị xâm nhập và nhận lệnh. |
| **Actions on Objectives** | Thực hiện mục tiêu như đánh cắp dữ liệu, mở rộng quyền kiểm soát hoặc triển khai ransomware. |

- Cyber Kill Chain là mô hình hỗ trợ hiểu diễn biến tấn công; trên thực tế đối tượng có thể lặp lại nhiều giai đoạn, ví dụ trinh sát nội bộ sau Initial Access.
- Mục tiêu của lực lượng phòng thủ là phát hiện và ngăn chặn hoạt động tấn công càng sớm càng tốt.

#### MITRE ATT&CK

- **Tactic:** Mục tiêu của adversary, ví dụ `Initial Access`, `Persistence`, `Privilege Escalation`.
- **Technique:** Phương thức thực hiện mục tiêu, ví dụ `T1105 — Ingress Tool Transfer`, `T1021 — Remote Services`.
- **Sub-technique:** Phương thức cụ thể hơn của Technique, ví dụ `T1003.001 — LSASS Memory`, `T1021.002 — SMB/Windows Admin Shares`.
- ATT&CK giúp mô tả hành vi đã quan sát, thiết kế detection, hỗ trợ điều tra và trao đổi giữa các analyst. Không phải một chuỗi giai đoạn bắt buộc theo thứ tự.

#### Pyramid of Pain

Thứ tự từ **dễ thay đổi** đến **khó thay đổi** đối với adversary:

1. `Hash Values`
2. `IP Addresses`
3. `Domain Names`
4. `Network/Host Artifacts`
5. `Tools`
6. `Tactics, Techniques & Procedures (TTPs)`

Phát hiện chỉ dựa trên hash/IP thường dễ bị né tránh bằng việc thay chỉ dấu; phát hiện theo hành vi/TTP có thể buộc adversary thay đổi cách hoạt động với chi phí cao hơn.

#### TheHive và ATT&CK

- **TheHive** quản lý **Alert** và **Case**, cho phép liên kết nhiều alert, theo dõi điều tra, bổ sung **Observable/IOC** và ánh xạ TTP.
- Lab trong bài sử dụng dịch vụ TheHive tại `http://TARGET_IP:9000`. Địa chỉ đích thực tế phụ thuộc phiên lab được khởi tạo.
- Ví dụ ánh xạ trong tài liệu: `T1190`, `T1059.001`, `T1543.003`, `T1003.001`, `T1021.001`, `T1486`.

### 3. Incident Handling Process Overview

- **Incident Handling Process** mô tả năng lực chuẩn bị, phát hiện và ứng phó sự kiện bảo mật. Các giai đoạn này **không ánh xạ một–một** với các giai đoạn của Cyber Kill Chain.
- Mô hình bốn giai đoạn được sử dụng trong bài học:
  1. **Preparation**
  2. **Detection & Analysis**
  3. **Containment, Eradication & Recovery**
  4. **Post-Incident Activity**
- Đây là **quy trình lặp (cyclic)**: bằng chứng mới có thể thay đổi hướng điều tra và kế hoạch xử lý. Preparation và Detection cần tiếp tục duy trì ngay cả khi đội đang ứng phó sự cố.
- Phải xem xét **toàn bộ phạm vi ảnh hưởng** khi thực hiện Containment. Việc xử lý không đồng bộ có thể tạo cơ hội để adversary thay đổi hành vi và duy trì truy cập.

#### Hai hoạt động chính

- **Investigating:** Xác định `patient zero` (nạn nhân/điểm nhiễm ban đầu nếu xác định được), xây dựng **Incident Timeline**, nhận diện tools/malware, các hệ thống bị xâm nhập và hoạt động đã xảy ra.
- **Recovering:** Xây dựng và thực hiện **Recovery Plan** để khôi phục hoạt động bình thường; sau đó hoàn thành báo cáo và **Lessons Learned**.

![Mô hình Incident Response Life Cycle sử dụng trong bài học](https://cdn.services-k8s.prod.aws.htb.systems/content/modules/148/ir-lifecycle.png)

### 4. Preparation Stage (Part 1)

#### Hai mục tiêu

1. Thiết lập năng lực **Incident Handling** trong tổ chức.
2. Triển khai/hiểu rõ các biện pháp bảo vệ nhằm phòng ngừa hoặc giảm tác động của security incident.

Dù không trực tiếp sở hữu mọi hoạt động phòng ngừa, đội IR cần hiểu các biện pháp đang có để điều tra và phối hợp hiệu quả.

#### Preparation Prerequisites

- Đội ngũ Incident Handling có kỹ năng; vẫn cần năng lực cơ bản tại nội bộ ngay cả khi thuê ngoài.
- Nhân viên được đào tạo **Security Awareness**.
- Chính sách, quy trình và tài liệu rõ ràng, cập nhật.
- Công cụ phần mềm, phần cứng phù hợp.

#### Policies & Documentation

Cần chuẩn bị và cập nhật:

- Danh bạ, vai trò và cơ chế liên lạc của IR, Legal/Compliance, Management, IT, Communications, bên thứ ba và cơ quan liên quan.
- **Incident Response Policy, Plan, Procedures**, quy định chia sẻ thông tin sự cố.
- **Golden Image**, **System/Network Baselines**, sơ đồ mạng, **Asset Inventory/CMDB**.
- Cơ chế truy cập đặc quyền khẩn cấp được kiểm soát, hạn chế thời gian và thu hồi sau khi sử dụng.
- Khả năng mua sắm/huy động tài nguyên khẩn cấp trong giới hạn đã phê duyệt.
- **Forensic/Investigative Cheat Sheets**.
- Năng lực ghi chép sự cố: **timestamp, action, result, owner**; thu thập đủ **Who, What, When, Where, Why, How**.

#### Tools & Jump Bag

Các nhóm công cụ, vật tư được nhắc đến:

- **Forensic Workstation**, công cụ tạo và phân tích disk image; công cụ thu thập và phân tích memory, live response, log, network traffic.
- **Write Blocker**, ổ lưu forensic image, dây mạng, switch, nguồn điện và dụng cụ vật lý.
- Công cụ tạo/tìm **IOC**, biểu mẫu **Chain of Custody**, mã hóa, ticket/case management.
- Khu vực lưu trữ/phân tích an toàn và hạ tầng tài liệu, trao đổi về sự cố độc lập với hệ thống có thể đã bị xâm nhập.

**Jump Bag:** Bộ thiết bị, công cụ và tài liệu được chuẩn bị sẵn để có thể triển khai ứng phó nhanh. Môi trường phân tích malware phải được **cô lập và kiểm soát rủi ro**, không sử dụng như workstation vận hành thông thường.

### 5. Preparation Stage (Part 2)

Các biện pháp được bài học khuyến nghị nhằm giảm nguy cơ xảy ra sự cố:

| Nhóm biện pháp | Ý chính |
| --- | --- |
| **DMARC / SPF / DKIM** | Hạn chế giả mạo domain gửi email; kiểm thử chính sách và xử lý các luồng gửi thay mặt để tránh chặn nhầm thư hợp lệ. |
| **Endpoint Hardening & EDR** | Dựa trên CIS/Microsoft baseline; quản lý quyền Local Admin bằng LAPS; xem xét LLMNR/NetBIOS, PowerShell, ASR, application allowlisting và **LOLBins**; triển khai EDR có khả năng quan sát phù hợp. |
| **Network Protection** | **Segmentation**, giảm bề mặt Internet-facing, kiểm soát kết nối cần thiết, IDS/IPS, **802.1X/NAC**; dùng Conditional Access trong môi trường danh tính/cloud phù hợp. |
| **Privileged Identity / MFA / Passwords** | Bảo vệ tài khoản đặc quyền, tránh dùng lại mật khẩu, áp dụng **MFA**, ưu tiên passphrase đủ dài và khó đoán. |
| **Vulnerability Scanning** | Quét lỗ hổng định kỳ/liên tục, ưu tiên xử lý lỗ hổng có rủi ro cao; nếu chưa thể vá thì áp dụng **compensating controls** như segmentation. |
| **User Awareness Training** | Đào tạo phát hiện và báo cáo bất thường, tổ chức mô phỏng phishing và các bài kiểm tra nhận thức có kiểm soát. |
| **Active Directory Security Assessment** | Rà soát cấu hình và các đường **Privilege Escalation**, loại bỏ các cơ hội khai thác dễ dàng. |
| **Purple Team Exercises** | Red Team và Blue Team phối hợp để kiểm thử **Logging, Monitoring, Detection, Response**, hiệu quả playbook và các khoảng trống quan sát. |

**Lưu ý:** Những cấu hình có thể ảnh hưởng vận hành (ví dụ chặn script, PowerShell Constrained Language, TLS inspection hoặc network controls) cần được kiểm thử và triển khai có đánh giá tác động.

### 6. Detection & Analysis Stage (Part 1)

#### Nguồn phát hiện

- Báo cáo của người dùng về hành vi bất thường.
- Alert từ **EDR, IDS/IPS, Firewall, SIEM** và các hệ thống giám sát khác.
- Kết quả **Threat Hunting**.
- Thông báo từ đối tác hoặc bên thứ ba.

Bốn lớp detection cần xem xét: **Network Perimeter**, **Internal Network**, **Endpoint**, **Application**.

#### Initial Investigation

Trước khi huy động ứng phó trên diện rộng, cần thu thập ngữ cảnh đủ để đánh giá alert:

- Thời gian xảy ra và thời điểm báo cáo; người phát hiện/người báo cáo; phương thức phát hiện.
- Loại sự cố và tình trạng còn tiếp diễn hay đã chấm dứt.
- Danh sách hệ thống bị ảnh hưởng, **Hostname, IP, OS, Location, Owner, Business Purpose, Current State**.
- Những người đã truy cập hệ thống và các hành động đã thực hiện.
- Nếu có malware: thời điểm phát hiện, loại malware, file/hash, hệ thống liên quan và các bản sao phục vụ forensic.
- Xác định **mức độ quan trọng của tài sản** để hỗ trợ quyết định ưu tiên ứng phó.

#### Incident Timeline

- Sắp xếp sự kiện theo **thời điểm thực sự xảy ra**, không theo thứ tự analyst tìm thấy bằng chứng.
- Chuẩn hóa **timezone** và nguồn thời gian.
- Timeline giúp ghép nối các sự kiện và phát hiện dấu hiệu mở rộng phạm vi sự cố.

| Date | Time of the event | Hostname | Event description | Data source |
| --- | --- | --- | --- | --- |
| 09/09/2021 | 13:31 CET | SQLServer01 | Phát hiện công cụ `Mimikatz` | Antivirus Software |

#### Incident Severity & Extent

Bảy câu hỏi đánh giá:

1. Mức độ tác động khi khai thác thành công là gì?
2. Điều kiện cần để khai thác là gì?
3. Hệ thống nghiệp vụ trọng yếu có thể bị ảnh hưởng không?
4. Có biện pháp remediation được đề xuất không?
5. Bao nhiêu hệ thống đã bị ảnh hưởng?
6. Exploit có đang được sử dụng trong thực tế (`in the wild`) không?
7. Exploit có khả năng lây lan kiểu **worm-like** không?

Sự cố ảnh hưởng lớn hoặc phạm vi lan rộng cần **Escalation** phù hợp.

#### Confidentiality & Communication

- Thông tin điều tra được chia sẻ theo **Need-to-Know**, đồng thời tuân thủ yêu cầu pháp lý và quyết định truyền thông được phê duyệt.
- Đặt mục tiêu điều tra, xác định nguồn bằng chứng, các điều chưa biết và cập nhật kỳ vọng khi có manh mối mới.
- Duy trì thông tin tới Management và các stakeholders có trách nhiệm.

### 7. Detection & Analysis Stage (Part 2)

#### Mục tiêu điều tra

Cần làm rõ **What happened?** và **How did it happen?**. Chỉ xây dựng lại hệ thống mà không xác định được điểm vào, công cụ và phạm vi ảnh hưởng có thể khiến đối tượng tái xâm nhập.

#### Chu trình điều tra lặp lại

1. **Creation & Usage of IOCs:** Tạo, chuẩn hóa, tra cứu và đối chiếu chỉ dấu xâm nhập.
2. **Identification of New Leads & Impacted Systems:** Xác định manh mối mới và hệ thống liên quan, đánh giá/loại bỏ **False Positive**.
3. **Data Collection & Analysis:** Thu thập, bảo toàn và phân tích dữ liệu để trả lời câu hỏi điều tra, tiếp tục mở rộng manh mối.

Không thu hẹp toàn bộ cuộc điều tra vào một công cụ độc hại hay một IOC đơn lẻ. Mọi phát hiện mới cần được kiểm chứng và đưa vào timeline nếu có giá trị.

![Chu trình IOC - tìm hệ thống bị ảnh hưởng - thu thập và phân tích](https://cdn.services-k8s.prod.aws.htb.systems/content/modules/148/ir-ioc.png)

#### IOC, STIX, YARA và TheHive

- IOC có thể là **IP, hash, filename, domain** hoặc artifact liên quan.
- Tài liệu giới thiệu **OpenIOC**, **YARA** và **STIX**; STIX là định dạng cấu trúc trao đổi threat intelligence, còn YARA thường dùng mô tả/matching mẫu dữ liệu hoặc malware. Không xem chúng là công cụ hoàn toàn tương đương.
- Trong **TheHive**, thêm IOC vào mục **Observables** của Alert/Case và đánh dấu thích hợp.
- Công cụ tìm kiếm IOC có thể dùng PowerShell/WMI hoặc nền tảng tập trung; cần biết tác động và dấu vết mà công cụ để lại.
- Tránh để lộ hoặc lưu cache **privileged credentials** trên hệ thống nghi vấn; lưu ý khác biệt về cách xác thực giữa WinRM, PsExec và các phương thức đăng nhập.

#### Data Collection, Forensics và Chain of Custody

- **Live Response** thu thập dữ liệu khi máy vẫn chạy, gồm các volatile artifacts có thể mất khi tắt máy.
- **Offline Analysis** phù hợp với những tình huống cần làm việc trên bản sao hoặc hệ thống đã dừng, nhưng phải cân nhắc mất dữ liệu RAM.
- Giảm tối đa thay đổi lên hệ thống nguồn; bảo toàn bằng chứng và ghi đầy đủ **Chain of Custody**.
- **Disk Forensics**, **Memory Forensics**, **Malware Analysis** thường tốn thời gian; kết quả được dùng để xác thực manh mối và cập nhật timeline.

#### AI hỗ trợ Threat Detection / IR

- AI/LLM có thể hỗ trợ **Alert Triage**, **Alert Correlation**, dựng **Attack Story/Timeline**, hỗ trợ response playbook và Lessons Learned.
- Ví dụ trong bài là **Elastic Security Attack Discovery**, tổng hợp các alert liên quan và liên hệ hành vi với ATT&CK.
- Kết quả do AI tạo ra cần được analyst kiểm chứng bằng log và forensic evidence trước khi kết luận.

### 8. Containment, Eradication, and Recovery Stage

#### Containment — Ngăn chặn lan rộng

Mục tiêu là hạn chế tác động và ngăn đối tượng tiếp tục hoạt động, đồng thời bảo toàn bằng chứng và phối hợp biện pháp giữa các hệ thống liên quan.

- **Short-term Containment:** Biện pháp ngắn hạn, hạn chế thay đổi hệ thống như cô lập VLAN, ngắt mạng, điều hướng/chặn C2 phù hợp; tạo thời gian điều tra và chuẩn bị chiến lược lâu dài.
- **Long-term Containment:** Biện pháp bền vững hơn như đổi mật khẩu, áp dụng firewall rule, bổ sung host-based detection, vá lỗi, dừng hệ thống nếu được phê duyệt.
- Khi cần tắt hệ thống hoặc ảnh hưởng hoạt động nghiệp vụ, phải phối hợp với **Business Owner** và có chấp thuận thích hợp.

#### Eradication — Loại bỏ

- Loại bỏ malware, persistence và nguyên nhân gốc cho phép xâm nhập.
- Có thể **rebuild**, phục hồi từ backup, cài patch, triển khai system hardening trên hệ thống bị ảnh hưởng và phạm vi rộng hơn khi cần.
- Vá một lỗ hổng riêng lẻ **không đồng nghĩa** sự cố đã kết thúc.

#### Recovery — Khôi phục

- Khôi phục dữ liệu, dịch vụ; **Business Owner** xác nhận hệ thống hoạt động và dữ liệu đầy đủ trước khi quay lại production.
- Tăng cường monitoring/logging trên các hệ thống đã khôi phục, chú ý:
  - `Unusual Logons`
  - `Unusual Processes`
  - `Suspicious Registry Changes`
- Sự cố lớn có thể yêu cầu recovery theo nhiều giai đoạn, từ kiểm soát ngắn hạn đến cải tiến an ninh bền vững.

![Containment, Eradication, and Recovery Stage](https://cdn.services-k8s.prod.aws.htb.systems/content/modules/148/ir_stages.png)

### 9. Post-Incident Activity Stage

#### Mục tiêu

- Tổng kết **What happened**, những biện pháp đã triển khai và mức độ hiệu quả.
- Họp **Lessons Learned** với các stakeholders tham gia ứng phó sau khi sự cố được xử lý và có báo cáo tổng kết.
- Thực hiện **Root Cause Analysis (RCA)**, cập nhật policies/playbooks, cải thiện detection/monitoring và chia sẻ kiến thức.

#### Incident Reporting

Báo cáo cuối cùng nên giải đáp:

1. Sự cố xảy ra như thế nào, vào thời điểm nào?
2. Đội IR thực hiện plans/playbooks/policies/procedures hiệu quả đến đâu?
3. Các đơn vị nghiệp vụ đã phối hợp, cung cấp thông tin kịp thời chưa? Cần cải thiện gì?
4. Đã thực hiện những biện pháp **Containment** và **Eradication** nào?
5. Cần áp dụng biện pháp phòng ngừa nào để tránh lặp lại?
6. Cần bổ sung tools/resources nào để phát hiện và phân tích sự cố tương tự?

Báo cáo cũng phục vụ thống kê số sự cố, thời gian xử lý, hành động đã thực hiện, chi phí và ảnh hưởng; có thể hỗ trợ hoạt động pháp lý khi phù hợp. Cần xem xét lại cả **năng lực nhân sự, đào tạo, công cụ, mức độ sẵn sàng và cơ cấu đội IR**, không chỉ tài liệu.

![Post-Incident Activity Stage](https://cdn.services-k8s.prod.aws.htb.systems/content/modules/148/post-incident.png)

### 10. Analysis of Insight Nexus Breach

> **Case Study của HTB:** Các actor, IP, host, domain và file dưới đây là dữ liệu thuộc tình huống học tập; không mặc nhiên xem là Threat Intelligence/IOC thực tế ngoài lab.

#### Incident Scenario & Environment

**Insight Nexus** là công ty market research/data analytics có môi trường gồm:

- Internet-facing **ManageEngine ADManager Plus**: `manage.insightnexus.com` (HTTPS/443).
- PHP Client Reports Portal: `portal.insightnexus.com` (có chức năng upload).
- Domain Controller `DC01.insight.local`; File Server `FS01.insight.local`; Database Server `DB01.insight.local`.
- Workstation `DEV-021` có RDP exposed do cấu hình không phù hợp.
- Giám sát bằng **Wazuh/SIEM**, một phần endpoint có Wazuh agent; **TheHive** quản lý case và **Cortex** hỗ trợ enrichment.

#### Hai threat actor trong tình huống

- **Crimson Fox:** Nhóm chính, truy cập thông qua thông tin xác thực mặc định của ManageEngine, tiến hành AD reconnaissance, tạo tài khoản đặc quyền, truy cập RDP, triển khai MSI/spyware qua GPO và exfiltration.
- **Silent Jackal:** Nhóm thứ hai, khai thác vấn đề file upload ở PHP Portal và để lại `checkme.txt` với thông điệp “SilentJackal was here”. Dấu hiệu này khiến SOC mở rộng điều tra.

#### Attack Timeline — các mốc được nêu trong nguồn

| Thời điểm được nêu | Hoạt động | Evidence/Artifact |
| --- | --- | --- |
| `2025-10-01 03:12:02` | Crimson Fox đăng nhập ManageEngine với `admin/admin`. | Web/application audit log. |
| `2025-10-01 03:18:32.557 UTC` | `java.exe` từ ManageEngine tạo kết nối outbound HTTPS. | **Sysmon Event ID 3**, `103.112.60.117:443`. |
| `2025-10-02 04:02:11` | Enumeration domain users/computers; tạo tài khoản đặc quyền; phát hiện RDP exposed. | ManageEngine/AD logs. |
| `2025-10-04 02:03:12Z` | Remote Interactive Logon vào `DEV-021` theo log minh họa. | **Windows Event ID 4624**, `Logon Type 10`. |
| `2025-10-04 02:10:45` | PowerShell/GPO triển khai `java-update.msi` qua domain. | **Sysmon Event ID 11** (file create), **Event ID 1** (`msiexec.exe`). |
| Không có mốc chính xác trong đoạn mô tả | Truy cập network share, nén và upload dữ liệu. | **Windows Event ID 5140**; `diagnostics_data.zip`; HTTPS traffic. |
| Không có mốc chính xác trong đoạn mô tả | Silent Jackal khai thác PHP upload và tạo `checkme.txt`. | Web server artifacts/alerts. |

**Chỉ dấu và chi tiết kỹ thuật quan trọng:**

- C2/external IP theo kịch bản: `103.112.60.117`.
- Sysmon **Event ID 3**: `Image: C:\ManageEngine\jre\bin\java.exe`, `DestinationPort: 443`.
- Windows **4624**, **Logon Type 10**: đăng nhập Remote Interactive/RDP; cần kiểm tra `Source Network Address` và tài khoản thực tế trong log.
- Windows **5140**: Network share accessed.
- Sysmon **Event ID 11**: `C:\Windows\Temp\java-update.msi`.
- Sysmon **Event ID 1**: `msiexec /i C:\Windows\Temp\java-update.msi /quiet`.
- `diagnostics_data.zip`: file nén sử dụng trong hoạt động exfiltration của tình huống.
- Tài liệu đưa ví dụ **Sigma rule** phát hiện RDP logon từ public IP với `EventID: 4624`, `LogonType: 10` và điều kiện loại trừ dải địa chỉ nội bộ.

#### Detection Gaps

- **Alert fatigue** khiến dấu hiệu tạo file bất thường không được escalation kịp thời.
- Tài khoản ManageEngine mặc định chưa được đổi; thiếu MFA và kiểm soát truy cập vào management portal.
- Thiếu hoặc chưa đầy đủ việc đưa audit log ứng dụng vào SIEM, threat intelligence enrichment và monitoring đối với RDP từ public IP.
- Giám sát mạng, vulnerability assessment và phối hợp correlation chưa hiệu quả.

#### Immediate Incident Response Actions

1. **Case Creation & Triage:** Tạo case “Insight Nexus — ManageEngine Compromise” trong TheHive, liên kết alerts, phân công **Triage Analyst / Forensics Lead / Containment Lead / Communications Lead** và ưu tiên Critical khi xác nhận data exfiltration.
2. **Network Containment:** Chặn kết nối tới C2 tại perimeter/host firewall, thiết lập IDS signature theo kịch bản.
3. **Credential & Account Containment:** Vô hiệu hóa tài khoản liên quan, rotate credentials, thu hồi phiên đăng nhập, hạn chế management portal trong mạng nội bộ.
4. **Host Isolation:** Cô lập ManageEngine, `DEV-021` và các endpoint có dấu hiệu MSI deployment; dừng scheduled tasks/GPO deployment nghi vấn sau khi đánh giá tác động.
5. **Forensic Collection:** Thu thập volatile memory, process list, registry hives, disk image, ManageEngine audit logs, web access logs; lưu các mẫu `java-update.msi`, `diagnostics_data.zip` và artifact có liên quan.

#### ATT&CK Mapping trong nguồn bài học

- `T1595` — Active Scanning.
- `T1078.004` — Valid Accounts (được nguồn gán cho hành vi sử dụng default credentials; **cần đối chiếu sub-technique**).
- `T1190` — Exploit Public-Facing Application.
- `T1505` — Server Software Component (tài liệu dùng cho web shell/server-side component).
- `T1071.001` — Application Layer Protocol: Web Protocols.
- `T1560` — Archive Collected Data; `T1041` — Exfiltration Over C2 Channel.
- Nguồn còn nhắc `T1547`, `T1543`, `T1069` cho nhóm persistence/GPO; **cần đối chiếu** trước khi tái sử dụng làm mapping chính thức.

#### Lessons Learned

- Mật khẩu mặc định trên ứng dụng Internet-facing là rủi ro lớn.
- Nhiều threat actor có thể hoạt động đồng thời với mục tiêu và kỹ thuật khác nhau.
- Thiếu tương quan alert có thể làm chậm Containment, dù một artifact dễ thấy đã được phát hiện.
- Xóa file chỉ dấu không có nghĩa đã xử lý root cause, persistence hoặc toàn bộ tác động.

### 11. Skills Assessment

> **Phần đánh giá thực hành:** Chỉ tổng hợp yêu cầu, **không tự điền đáp án** hoặc khẳng định kết quả khi chưa thao tác trên lab.

#### Môi trường

- Đóng vai **Junior Incident Responder**.
- Khởi tạo máy lab bằng nút **Click here to spawn the target system!** trong HTB.
- Truy cập **TheHive** tại `http://TARGET_IP:9000` với tài khoản được cung cấp trong lab.

#### Triage the Alerts

- **Task 1:** Tạo case mới; tìm các alert liên quan tới sự cố Insight Nexus và liên kết chúng vào case.
- **Task 2:** Triage, enrichment và correlation trong TheHive; thêm thông tin hữu ích vào alert notes.
- **Task 3:** Kiểm tra alert có ghi chú chứa kết quả `netstat`; xác minh kết nối outbound còn tồn tại sau khi host đã recovery và rejoin domain.

![Ví dụ netstat trong TheHive](https://cdn.services-k8s.prod.aws.htb.systems/content/modules/148/ir-netstat.png)

#### Mapping to the Cyber Kill Chain / MITRE ATT&CK

Tình huống: người dùng mở attachment, downloader ghi `.exe` vào `%AppData%`, tạo khóa Registry `Run`, sau đó một công cụ đáng ngờ tải `VaultCli.dll` và gửi credentials tới external IP.

- **Task 1:** Ánh xạ hành vi download file, Registry persistence và exfiltration sang MITRE ATT&CK; phân tích vị trí trong Cyber Kill Chain.
- **Task 2:** Tìm alert liên quan đến **Mimikatz** trong TheHive và xác định **MITRE Technique ID**.

#### Investigate the Collected Logs

- **Task 1:** Phân tích `logs-wazuh.zip`, giải mã các PowerShell commands đáng ngờ và trích xuất IOC.
- **Task 2:** Xác định user thực thi PowerShell command đáng ngờ.

#### Vùng ghi kết quả thực hành

**Alerts/Case đã liên kết:**

**IOC và kết quả xác minh kết nối:**

**MITRE ATT&CK mapping:**

**PowerShell decoded content:**

**User thực thi và bằng chứng log:**

**Kết luận thực hành:**

## Công cụ và câu lệnh

| Công cụ / nguồn | Vai trò trong module |
| --- | --- |
| **TheHive** | Alert/Case Management, observables và theo dõi tiến độ xử lý. |
| **Wazuh / SIEM** | Tập trung log và tạo cảnh báo. |
| **Windows Security Event Logs** | Phân tích đăng nhập và truy cập tài nguyên; ví dụ `4624`, `5140`. |
| **Sysmon** | Theo dõi Process Creation (`1`), Network Connection (`3`), File Create (`11`). |
| **PowerShell / WMI** | Điều tra và tìm IOC; cần kiểm soát quyền và tác động lên máy đích. |
| **Sigma** | Mô tả detection logic có thể chuyển đổi theo nền tảng SIEM. |
| **YARA / OpenIOC / STIX** | Mẫu phát hiện và định dạng mô tả/chia sẻ CTI/IOC theo chức năng riêng của từng chuẩn. |
| **Netstat** | Quan sát trạng thái kết nối mạng trong phần assessment. |
| **Elastic Security Attack Discovery** | Ví dụ AI hỗ trợ correlation và dựng attack story. |

Ví dụ câu lệnh được nêu trong tình huống, **không phải hướng dẫn thực thi trong môi trường sản xuất**:

```text
msiexec /i C:\Windows\Temp\java-update.msi /quiet
```

## Thực hành

- [ ] Khởi tạo lab TheHive và kiểm tra alerts.
- [ ] Lọc và liên kết alerts liên quan Insight Nexus vào một case.
- [ ] Thêm notes/enrichment và tổng hợp timeline.
- [ ] Xác minh network connection từ `netstat` trong ngữ cảnh post-recovery.
- [ ] Mapping file download, Registry Run và credential exfiltration sang ATT&CK.
- [ ] Xác định Technique ID từ alert Mimikatz.
- [ ] Phân tích `logs-wazuh.zip`, giải mã PowerShell, trích xuất IOC và xác định user.
- [ ] Ghi lại bằng chứng, kết quả và hạn chế điều tra.

## Hình ảnh và bằng chứng

Các ảnh nguồn quan trọng được chèn trực tiếp trong section liên quan:

- Incident Response Life Cycle.
- Investigation Cycle và IOC.
- Containment / Eradication / Recovery.
- Post-Incident Activity.
- TheHive netstat trong Skills Assessment.

**Nên bổ sung sau khi thực hành:** screenshot TheHive case, từng alert, Timeline, IOC search, log, kết quả PowerShell decode và kết quả mapping. Không đưa dữ liệu nhạy cảm thực tế lên repository public.

## Bài học rút ra

- **Context trước kết luận:** Một alert riêng lẻ chưa đủ cho quyết định ứng phó; cần xác định tài sản, thời gian, nguồn log, hành vi và ảnh hưởng.
- **Điều tra có tính lặp:** IOC → hệ thống liên quan → thu thập/phân tích → manh mối mới; duy trì timeline và loại trừ false positives.
- **Phối hợp Containment:** Không chỉ xử lý máy có dấu hiệu nổi bật; cần đánh giá phạm vi, tài khoản, persistence và kết nối giữa các hệ thống.
- **Bằng chứng số:** Cân nhắc dữ liệu volatile, bảo toàn image/log và ghi Chain of Custody.
- **Đóng vòng cải tiến:** Sau Recovery cần Lessons Learned, nâng chất lượng detection, playbook, đội ngũ và phối hợp nghiệp vụ.
- **Tư duy Case Study:** Những IOC dễ thấy có thể chỉ phản ánh một nhóm actor, trong khi hoạt động nguy hiểm hơn đang bị bỏ sót.

## Tài liệu tham khảo

- HTB Academy — *Incident Handling Process* (nội dung 11 section do người học cung cấp).
- [NIST SP 800-61 Rev. 2 — Computer Security Incident Handling Guide (mô hình bốn giai đoạn được dùng trong bài)](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-61r2.pdf).
- [NIST SP 800-61 Rev. 3 — Incident Response Recommendations and Considerations for Cybersecurity Risk Management](https://csrc.nist.gov/pubs/sp/800/61/r3/final).
- [MITRE ATT&CK Enterprise](https://attack.mitre.org/matrices/enterprise/).
- [The DFIR Report — Confluence Exploit Leads to LockBit Ransomware](https://thedfirreport.com/2025/02/24/confluence-exploit-leads-to-lockbit-ransomware/).
- [Palo Alto Networks — Unit 42 Global Incident Response Report 2025](https://www.paloaltonetworks.com/resources/research/unit-42-incident-response-report-2025).
- [SigmaHQ — Detection rule về RDP từ public IP](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/account_management/win_security_successful_external_remote_rdp_login.yml).
- [CISA — Malware Analysis Report Associated with Microsoft SharePoint Vulnerabilities](https://www.cisa.gov/news-events/alerts/2025/08/06/cisa-releases-malware-analysis-report-associated-microsoft-sharepoint-vulnerabilities).

---

## Ghi chú đối chiếu nguồn (không thuộc nội dung trả lời Skills Assessment)

Các điểm dưới đây được **đánh dấu để người học kiểm tra**, không tự suy diễn hay thay thế bằng tình tiết ngoài tài liệu:

1. **NIST:** Sơ đồ bốn giai đoạn thuộc cách trình bày SP 800-61 Rev. 2; Rev. 3 là tài liệu mới hơn với cách tổ chức khác. Khi dùng sơ đồ phải gắn đúng phiên bản.
2. **Định nghĩa security incident:** Một số đoạn của section 1 dùng cách diễn đạt quá hẹp khi yêu cầu có ý định gây hại. Không thể dùng riêng yếu tố này để xác định mọi security incident.
3. **Section 4 — pháp lý:** Không diễn giải rằng *mọi* data breach phải báo cơ quan thực thi pháp luật trong một thời hạn cố định theo GDPR; nghĩa vụ thông báo cần xét loại dữ liệu, cơ quan có thẩm quyền, địa bàn và quy định áp dụng.
4. **Section 5 — DMARC/Endpoint:** DMARC không chặn mọi email phishing; hiệu quả phụ thuộc alignment/policy và hệ thống nhận. Những cấu hình hardening phải được thử nghiệm trước triển khai production.
5. **Section 7 — IOC standards:** STIX, OpenIOC và YARA có mục đích và cú pháp khác nhau; trường hợp mẫu JSON trong tài liệu nên tham khảo trực tiếp nguồn CISA thay vì coi đây là template hoàn chỉnh.
6. **Section 10 — mốc thời gian:** Nguồn có một số khác biệt giữa diễn biến mô tả và timestamp minh họa; không tự sắp xếp lại hoặc suy đoán thời điểm chưa có bằng chứng.
7. **Section 10 — cơ chế xâm nhập:** Tài liệu đề cập cả đăng nhập bằng `admin/admin` và **Unauthenticated RCE** trên ManageEngine. Cần phân biệt các tuyến khai thác; bản tóm tắt không khẳng định chúng là cùng một cơ chế.
8. **Section 10 — ATT&CK ID:** `T1078.004` và một số ID persistence/GPO trong mapping cần kiểm tra lại trên ATT&CK trước khi dùng trong detection/report chính thức.
9. **Section 11 — bài đánh giá:** Chưa có `logs-wazuh.zip`, TheHive session hoặc dữ liệu thực hành để xác định đáp án; mọi mục trả lời đang để trống có chủ đích.
