# RED 시작 페이지 — 공격·검증

## 1. 받기
```powershell
mkdir C:\zeroh; cd C:\zeroh
git clone https://github.com/ailab-kr/zeroh-red
git clone https://github.com/ailab-kr/zeroh-reports
```

## 2. 공격 대상 설치(블랙박스)
BLUE가 배포 알림을 낸 태그만 설치합니다. 방어 소스를 읽고 공격을 맞추지 않습니다.
```powershell
python -m pip install "git+https://github.com/ailab-kr/zeroh-blue@<태그>"   # 접근 권한이 있는 구성원만
```

## 3. 시험 묶음 만들기
1. [NOTICE.md](NOTICE.md)의 배포처에서 공개 자료를 받아 `eval/external/<이름>/`에 둡니다(받은 파일은 실행하지 않음).
2. 변환 예: `python -I converters/make_pack_tau.py --outdir C:/zeroh/exp_pack_B3`
   - 묶음 해시·행 수만 출력됩니다. 정답표는 `redteam/exp/`(커밋 안 됨)에 남습니다.

## 4. 관문
```powershell
python -I gate/loop_eval.py C:\zeroh\blue_<태그> <이름>   # 개봉 자료 전체 판정(조정·확인 절반)
python -I gate/diff_runs.py <기준 이름> <새 이름>          # 기준판보다 느슨해진 행 찾기
```
- 시험 문자열을 명령줄에 직접 넣지 않습니다(항상 파일로).
- 판정은 격리된 임시 폴더에서만 봅니다. 실제 설정은 건드리지 않습니다.

## 5. 보고
[보고 양식](https://github.com/ailab-kr/zeroh-reports/blob/main/templates/report.md) — 공개 저장소에는 고쳐진 뒤의 요약만, 재현 문구·미해결 빈틈은 쓰지 않습니다.
