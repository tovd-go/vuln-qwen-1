<template>
  <div style="min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0f172a">
    <div style="width:400px;padding:40px;background:#1e293b;border-radius:12px;border:1px solid #334155">
      <h2 style="text-align:center;margin:0 0 8px;color:#e2e8f0;font-size:22px">
        Vuln Platform
      </h2>
      <p style="text-align:center;color:#64748b;font-size:13px;margin:0 0 30px">
        Distributed Vulnerability Scanner
      </p>
      <router-view />
    </div>
  </div>
</template>
