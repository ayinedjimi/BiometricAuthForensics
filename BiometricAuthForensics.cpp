// BiometricAuthForensics.cpp - Analyse forensique Windows Hello biométrie
// Partie de WinToolsSuite - Outils forensics Windows
// Parse logs Windows Hello, templates biométriques (métadonnées), tentatives ratées

#define UNICODE
#define _UNICODE
#define WIN32_LEAN_AND_MEAN

#include <windows.h>
#include <commctrl.h>
#include <winevt.h>
#include <winbio.h>
#include <stdio.h>
#include <vector>
#include <string>
#include <map>

#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "wevtapi.lib")
#pragma comment(lib, "winbio.lib")
#pragma comment(lib, "advapi32.lib")

// RAII Wrappers
class EvtHandle {
    EVT_HANDLE h;
public:
    EvtHandle() : h(nullptr) {}
    explicit EvtHandle(EVT_HANDLE handle) : h(handle) {}
    ~EvtHandle() { if (h) EvtClose(h); }
    EVT_HANDLE* operator&() { return &h; }
    operator EVT_HANDLE() const { return h; }
};

class WinBioSession {
    WINBIO_SESSION_HANDLE h;
public:
    WinBioSession() : h(0) {}
    ~WinBioSession() { if (h) WinBioCloseSession(h); }
    WINBIO_SESSION_HANDLE* operator&() { return &h; }
    operator WINBIO_SESSION_HANDLE() const { return h; }
};

struct BiometricEvent {
    SYSTEMTIME timestamp;
    std::wstring username;
    std::wstring bioType;
    DWORD databaseId;
    bool success;
    double failureRate;
    std::wstring notes;
};

struct BiometricDatabase {
    DWORD databaseId;
    std::wstring bioType;
    int enrollmentCount;
    std::wstring status;
};

// Globales
HINSTANCE g_hInst;
HWND g_hListView;
HWND g_hStatus;
std::vector<BiometricEvent> g_events;
std::map<std::wstring, int> g_failureStats; // username -> échecs
wchar_t g_logPath[MAX_PATH];
FILE* g_logFile = nullptr;

// Logging
class Logger {
public:
    Logger(const wchar_t* path) {
        _wfopen_s(&g_logFile, path, L"a,ccs=UTF-8");
        Log(L"=== BiometricAuthForensics démarré ===");
    }
    ~Logger() {
        Log(L"=== Session terminée ===");
        if (g_logFile) fclose(g_logFile);
    }
    static void Log(const wchar_t* msg) {
        if (!g_logFile) return;
        SYSTEMTIME st;
        GetLocalTime(&st);
        fwprintf(g_logFile, L"[%04d-%02d-%02d %02d:%02d:%02d] %s\n",
            st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, msg);
        fflush(g_logFile);
    }
};

void Status(const wchar_t* msg) {
    SetWindowTextW(g_hStatus, msg);
    Logger::Log(msg);
}

const wchar_t* GetBioTypeName(DWORD bioType) {
    switch (bioType) {
        case 0x00000008: return L"Empreinte digitale";
        case 0x00000010: return L"Reconnaissance faciale";
        case 0x00000020: return L"Iris";
        case 0x00000040: return L"Voix";
        default: return L"Inconnu";
    }
}

DWORD WINAPI AnalyzeEventsThread(LPVOID param) {
    Status(L"Ouverture Event Log Microsoft-Windows-Biometrics/Operational...");

    // Query Event Log Biometrics
    const wchar_t* channel = L"Microsoft-Windows-Biometrics/Operational";

    // Vérifier si canal existe
    EvtHandle hChannel(EvtOpenChannelConfig(nullptr, channel, 0));
    if (!hChannel) {
        MessageBoxW(nullptr,
            L"Canal Biometrics non trouvé\n\n"
            L"Windows Hello possiblement non configuré\n"
            L"ou logs biométriques désactivés",
            L"Avertissement", MB_ICONWARNING);
        Status(L"Canal Biometrics non disponible");
        return 1;
    }

    // Query événements (Event ID 4104, 4105, 4106)
    const wchar_t* query =
        L"<QueryList>"
        L"  <Query Id='0' Path='Microsoft-Windows-Biometrics/Operational'>"
        L"    <Select Path='Microsoft-Windows-Biometrics/Operational'>"
        L"      *[System[(EventID=4104 or EventID=4105 or EventID=4106)]]"
        L"    </Select>"
        L"  </Query>"
        L"</QueryList>";

    EvtHandle hQuery(EvtQuery(nullptr, channel, query, EvtQueryChannelPath | EvtQueryReverseDirection));
    if (!hQuery) {
        MessageBoxW(nullptr,
            L"Impossible d'interroger Event Log Biometrics\n\n"
            L"Vérifier :\n"
            L"- Windows Hello configuré\n"
            L"- Audit biométrique activé\n"
            L"- Privilèges administrateur",
            L"Erreur", MB_ICONERROR);
        Status(L"Erreur : Query Event Log échouée");
        return 1;
    }

    Status(L"Parsing événements biométriques...");

    g_events.clear();
    g_failureStats.clear();
    SendMessage(g_hListView, LVM_DELETEALLITEMS, 0, 0);

    EVT_HANDLE events[100];
    DWORD returned = 0;
    int totalEvents = 0;

    while (EvtNext(hQuery, 100, events, INFINITE, 0, &returned)) {
        for (DWORD i = 0; i < returned; i++) {
            EvtHandle hEvent(events[i]);

            // Render event XML
            DWORD xmlSize = 0;
            DWORD propertyCount = 0;
            EvtRender(nullptr, hEvent, EvtRenderEventXml, 0, nullptr, &xmlSize, &propertyCount);

            std::vector<wchar_t> xml(xmlSize / sizeof(wchar_t) + 1);
            if (!EvtRender(nullptr, hEvent, EvtRenderEventXml, xmlSize, xml.data(), &xmlSize, &propertyCount))
                continue;

            std::wstring xmlStr(xml.data());

            BiometricEvent evt;

            // Extraction Event ID
            size_t pos = xmlStr.find(L"<EventID>");
            DWORD eventId = 0;
            if (pos != std::wstring::npos) {
                pos += 9;
                eventId = _wtoi(xmlStr.substr(pos, 4).c_str());
            }

            // Timestamp
            ULONGLONG timestamp = 0;
            EvtHandle hContext(EvtCreateRenderContext(0, nullptr, EvtRenderContextSystem));
            if (hContext) {
                DWORD bufferSize = 0;
                DWORD bufferUsed = 0;
                EvtRender(hContext, hEvent, EvtRenderEventValues, 0, nullptr, &bufferUsed, &propertyCount);
                std::vector<BYTE> buffer(bufferUsed);
                if (EvtRender(hContext, hEvent, EvtRenderEventValues, bufferUsed, buffer.data(), &bufferUsed, &propertyCount)) {
                    auto* values = (PEVT_VARIANT)buffer.data();
                    if (propertyCount > 7 && values[7].Type == EvtVarTypeFileTime) {
                        timestamp = values[7].FileTimeVal;
                    }
                }
            }

            if (timestamp != 0) {
                FILETIME ft;
                ft.dwLowDateTime = (DWORD)(timestamp & 0xFFFFFFFF);
                ft.dwHighDateTime = (DWORD)(timestamp >> 32);
                FileTimeToSystemTime(&ft, &evt.timestamp);
            }

            // Parse XML pour extraire données
            // Username (UserData)
            pos = xmlStr.find(L"<UserData>");
            if (pos != std::wstring::npos) {
                size_t userStart = xmlStr.find(L"<User>", pos);
                if (userStart != std::wstring::npos) {
                    userStart += 6;
                    size_t userEnd = xmlStr.find(L"</User>", userStart);
                    evt.username = xmlStr.substr(userStart, userEnd - userStart);
                }
            }

            // Database ID
            pos = xmlStr.find(L"<DatabaseId>");
            if (pos != std::wstring::npos) {
                pos += 12;
                evt.databaseId = _wtoi(xmlStr.substr(pos, 10).c_str());
            }

            // BioType (approximatif depuis database ID ou contexte)
            evt.bioType = L"Empreinte digitale"; // Par défaut (le plus courant)
            if (xmlStr.find(L"Face") != std::wstring::npos || xmlStr.find(L"Facial") != std::wstring::npos) {
                evt.bioType = L"Reconnaissance faciale";
            } else if (xmlStr.find(L"Iris") != std::wstring::npos) {
                evt.bioType = L"Iris";
            }

            // Success/Failure
            switch (eventId) {
                case 4104: // Enrollment
                    evt.success = true;
                    evt.notes = L"Enrollment réussi";
                    break;
                case 4105: // Identification success
                    evt.success = true;
                    evt.notes = L"Identification réussie";
                    break;
                case 4106: // Identification failed
                    evt.success = false;
                    evt.notes = L"Identification échouée";
                    g_failureStats[evt.username]++;
                    break;
                default:
                    evt.success = true;
                    break;
            }

            evt.failureRate = 0.0;

            g_events.push_back(evt);
            totalEvents++;
        }

        wchar_t buf[128];
        swprintf_s(buf, L"Parsing : %d événements trouvés...", totalEvents);
        Status(buf);
    }

    // Calcul taux échec par utilisateur
    for (auto& evt : g_events) {
        if (!evt.username.empty()) {
            int totalUser = 0;
            int failures = g_failureStats[evt.username];
            for (const auto& e : g_events) {
                if (e.username == evt.username) totalUser++;
            }
            if (totalUser > 0) {
                evt.failureRate = (double)failures / totalUser * 100.0;
            }
        }
    }

    // Affichage ListView
    int index = 0;
    for (const auto& evt : g_events) {
        LVITEMW lvi = { 0 };
        lvi.mask = LVIF_TEXT;
        lvi.iItem = index++;

        wchar_t timestamp[128];
        swprintf_s(timestamp, L"%04d-%02d-%02d %02d:%02d:%02d",
            evt.timestamp.wYear, evt.timestamp.wMonth, evt.timestamp.wDay,
            evt.timestamp.wHour, evt.timestamp.wMinute, evt.timestamp.wSecond);
        lvi.pszText = timestamp;
        int itemIndex = (int)SendMessageW(g_hListView, LVM_INSERTITEMW, 0, (LPARAM)&lvi);

        ListView_SetItemText(g_hListView, itemIndex, 1, const_cast<wchar_t*>(evt.username.c_str()));
        ListView_SetItemText(g_hListView, itemIndex, 2, const_cast<wchar_t*>(evt.bioType.c_str()));

        wchar_t dbId[32];
        swprintf_s(dbId, L"%u", evt.databaseId);
        ListView_SetItemText(g_hListView, itemIndex, 3, dbId);

        ListView_SetItemText(g_hListView, itemIndex, 4, evt.success ? L"Réussite" : L"Échec");

        wchar_t rate[32];
        swprintf_s(rate, L"%.1f%%", evt.failureRate);
        ListView_SetItemText(g_hListView, itemIndex, 5, rate);

        ListView_SetItemText(g_hListView, itemIndex, 6, const_cast<wchar_t*>(evt.notes.c_str()));
    }

    wchar_t buf[128];
    swprintf_s(buf, L"Analyse terminée : %zu événements biométriques", g_events.size());
    Status(buf);

    return 0;
}

void ListDatabases() {
    WinBioSession session;
    HRESULT hr = WinBioOpenSession(
        WINBIO_TYPE_FINGERPRINT,
        WINBIO_POOL_SYSTEM,
        WINBIO_FLAG_DEFAULT,
        nullptr,
        0,
        nullptr,
        &session
    );

    if (FAILED(hr)) {
        MessageBoxW(nullptr,
            L"Impossible d'ouvrir session WinBio\n\n"
            L"Windows Hello possiblement non configuré\n"
            L"ou aucun capteur biométrique détecté",
            L"Info", MB_ICONINFORMATION);
        return;
    }

    WINBIO_IDENTITY identity = { 0 };
    WINBIO_UNIT_ID unitId = 0;
    WINBIO_BIOMETRIC_SUBTYPE subType = 0;

    // Énumération databases
    PWINBIO_STORAGE_SCHEMA schemas = nullptr;
    SIZE_T schemaCount = 0;

    hr = WinBioEnumDatabases(WINBIO_TYPE_FINGERPRINT, &schemas, &schemaCount);
    if (FAILED(hr)) {
        MessageBoxW(nullptr, L"Impossible d'énumérer databases biométriques", L"Erreur", MB_ICONERROR);
        return;
    }

    std::wstring dbList;
    for (SIZE_T i = 0; i < schemaCount; i++) {
        wchar_t buf[512];
        swprintf_s(buf, L"Database ID: {%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}\n"
            L"Path: %s\n"
            L"Flags: 0x%08X\n\n",
            schemas[i].DatabaseId.Data1,
            schemas[i].DatabaseId.Data2,
            schemas[i].DatabaseId.Data3,
            schemas[i].DatabaseId.Data4[0],
            schemas[i].DatabaseId.Data4[1],
            schemas[i].DatabaseId.Data4[2],
            schemas[i].DatabaseId.Data4[3],
            schemas[i].DatabaseId.Data4[4],
            schemas[i].DatabaseId.Data4[5],
            schemas[i].DatabaseId.Data4[6],
            schemas[i].DatabaseId.Data4[7],
            schemas[i].FilePath,
            schemas[i].Attributes);
        dbList += buf;
    }

    WinBioFree(schemas);

    if (dbList.empty()) {
        dbList = L"Aucune database biométrique trouvée";
    }

    MessageBoxW(nullptr, dbList.c_str(), L"Databases Biométriques", MB_ICONINFORMATION);
    Logger::Log(dbList.c_str());
}

void ShowUserStatistics() {
    if (g_events.empty()) {
        MessageBoxW(nullptr, L"Aucune donnée\nAnalyser les événements d'abord", L"Info", MB_ICONINFORMATION);
        return;
    }

    // Statistiques par utilisateur
    std::map<std::wstring, int> totalAttempts;
    std::map<std::wstring, int> successes;
    std::map<std::wstring, int> failures;

    for (const auto& evt : g_events) {
        if (evt.username.empty()) continue;
        totalAttempts[evt.username]++;
        if (evt.success) successes[evt.username]++;
        else failures[evt.username]++;
    }

    std::wstring stats;
    for (const auto& pair : totalAttempts) {
        const auto& user = pair.first;
        int total = pair.second;
        int success = successes[user];
        int failure = failures[user];
        double failRate = (double)failure / total * 100.0;

        wchar_t buf[256];
        swprintf_s(buf, L"%s:\n  Total: %d | Succès: %d | Échecs: %d | Taux échec: %.1f%%\n\n",
            user.c_str(), total, success, failure, failRate);
        stats += buf;
    }

    if (stats.empty()) {
        stats = L"Aucune donnée utilisateur disponible";
    }

    MessageBoxW(nullptr, stats.c_str(), L"Statistiques Utilisateur", MB_ICONINFORMATION);
}

void ExportToCSV() {
    if (g_events.empty()) {
        MessageBoxW(nullptr, L"Aucune donnée à exporter", L"Info", MB_ICONINFORMATION);
        return;
    }

    wchar_t path[MAX_PATH];
    OPENFILENAMEW ofn = { sizeof(ofn) };
    wcscpy_s(path, L"biometric_events.csv");
    ofn.lpstrFilter = L"CSV Files\0*.csv\0All Files\0*.*\0";
    ofn.lpstrFile = path;
    ofn.nMaxFile = MAX_PATH;
    ofn.Flags = OFN_OVERWRITEPROMPT;

    if (!GetSaveFileNameW(&ofn)) return;

    FILE* f = nullptr;
    _wfopen_s(&f, path, L"w,ccs=UTF-8");
    if (!f) {
        MessageBoxW(nullptr, L"Impossible de créer le fichier CSV", L"Erreur", MB_ICONERROR);
        return;
    }

    fwprintf(f, L"\uFEFF"); // BOM UTF-8
    fwprintf(f, L"Timestamp;Utilisateur;TypeBio;DatabaseID;Réussite;TauxÉchec;Notes\n");

    for (const auto& evt : g_events) {
        fwprintf(f, L"\"%04d-%02d-%02d %02d:%02d:%02d\";\"%s\";\"%s\";%u;%s;%.1f%%;\"%s\"\n",
            evt.timestamp.wYear, evt.timestamp.wMonth, evt.timestamp.wDay,
            evt.timestamp.wHour, evt.timestamp.wMinute, evt.timestamp.wSecond,
            evt.username.c_str(),
            evt.bioType.c_str(),
            evt.databaseId,
            evt.success ? L"Réussite" : L"Échec",
            evt.failureRate,
            evt.notes.c_str());
    }

    fclose(f);

    wchar_t msg[512];
    swprintf_s(msg, L"Export CSV réussi :\n%s\n\n%zu événements exportés", path, g_events.size());
    MessageBoxW(nullptr, msg, L"BiometricAuthForensics", MB_ICONINFORMATION);
    Logger::Log(msg);
}

LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
        case WM_CREATE: {
            // ListView
            g_hListView = CreateWindowExW(0, WC_LISTVIEWW, nullptr,
                WS_CHILD | WS_VISIBLE | LVS_REPORT | LVS_SINGLESEL,
                10, 10, 960, 500, hwnd, (HMENU)1, g_hInst, nullptr);

            ListView_SetExtendedListViewStyle(g_hListView, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES);

            LVCOLUMNW lvc = { 0 };
            lvc.mask = LVCF_TEXT | LVCF_WIDTH;

            lvc.cx = 150; lvc.pszText = const_cast<wchar_t*>(L"Timestamp");
            ListView_InsertColumn(g_hListView, 0, &lvc);
            lvc.cx = 150; lvc.pszText = const_cast<wchar_t*>(L"Utilisateur");
            ListView_InsertColumn(g_hListView, 1, &lvc);
            lvc.cx = 160; lvc.pszText = const_cast<wchar_t*>(L"Type Biométrie");
            ListView_InsertColumn(g_hListView, 2, &lvc);
            lvc.cx = 100; lvc.pszText = const_cast<wchar_t*>(L"Database ID");
            ListView_InsertColumn(g_hListView, 3, &lvc);
            lvc.cx = 80; lvc.pszText = const_cast<wchar_t*>(L"Réussite");
            ListView_InsertColumn(g_hListView, 4, &lvc);
            lvc.cx = 100; lvc.pszText = const_cast<wchar_t*>(L"Taux Échec");
            ListView_InsertColumn(g_hListView, 5, &lvc);
            lvc.cx = 220; lvc.pszText = const_cast<wchar_t*>(L"Notes");
            ListView_InsertColumn(g_hListView, 6, &lvc);

            // Boutons
            CreateWindowW(L"BUTTON", L"Analyser Événements", WS_CHILD | WS_VISIBLE,
                10, 520, 160, 30, hwnd, (HMENU)100, g_hInst, nullptr);
            CreateWindowW(L"BUTTON", L"Lister Databases", WS_CHILD | WS_VISIBLE,
                180, 520, 140, 30, hwnd, (HMENU)101, g_hInst, nullptr);
            CreateWindowW(L"BUTTON", L"Stats Utilisateur", WS_CHILD | WS_VISIBLE,
                330, 520, 140, 30, hwnd, (HMENU)102, g_hInst, nullptr);
            CreateWindowW(L"BUTTON", L"Exporter CSV", WS_CHILD | WS_VISIBLE,
                480, 520, 130, 30, hwnd, (HMENU)103, g_hInst, nullptr);

            // Status
            g_hStatus = CreateWindowW(L"STATIC", L"Prêt - BiometricAuthForensics v1.0",
                WS_CHILD | WS_VISIBLE | SS_LEFT,
                10, 560, 960, 20, hwnd, nullptr, g_hInst, nullptr);

            break;
        }

        case WM_COMMAND:
            switch (LOWORD(wp)) {
                case 100: // Analyser
                    CreateThread(nullptr, 0, AnalyzeEventsThread, nullptr, 0, nullptr);
                    break;
                case 101: // Databases
                    ListDatabases();
                    break;
                case 102: // Stats
                    ShowUserStatistics();
                    break;
                case 103: // Export
                    ExportToCSV();
                    break;
            }
            break;

        case WM_DESTROY:
            PostQuitMessage(0);
            break;

        default:
            return DefWindowProcW(hwnd, msg, wp, lp);
    }
    return 0;
}

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, LPWSTR, int nCmdShow) {
    g_hInst = hInstance;

    // Init log
    GetModuleFileNameW(nullptr, g_logPath, MAX_PATH);
    wchar_t* lastSlash = wcsrchr(g_logPath, L'\\');
    if (lastSlash) wcscpy_s(lastSlash + 1, MAX_PATH - (lastSlash - g_logPath + 1), L"BiometricAuthForensics.log");
    Logger logger(g_logPath);

    // Init Common Controls
    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_LISTVIEW_CLASSES };
    InitCommonControlsEx(&icc);

    // Avertissement
    MessageBoxW(nullptr,
        L"BiometricAuthForensics\n\n"
        L"Analyse forensique Windows Hello biométrie\n\n"
        L"AVERTISSEMENT :\n"
        L"- Templates biométriques NON extraits (métadonnées uniquement)\n"
        L"- Usage forensics/audit légitime uniquement\n"
        L"- Respecter vie privée utilisateurs",
        L"Avertissement", MB_ICONINFORMATION);

    // Fenêtre
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInstance;
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wc.lpszClassName = L"BiometricAuthForensicsClass";
    wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
    RegisterClassW(&wc);

    HWND hwnd = CreateWindowW(wc.lpszClassName,
        L"BiometricAuthForensics - Analyse Windows Hello Biométrie",
        WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT, CW_USEDEFAULT, 1000, 640,
        nullptr, nullptr, hInstance, nullptr);

    ShowWindow(hwnd, nCmdShow);
    UpdateWindow(hwnd);

    MSG msg;
    while (GetMessage(&msg, nullptr, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessage(&msg);
    }

    return (int)msg.wParam;
}
