// Lightweight pattern scan of versioned text, not a replacement for a dedicated scanner.
const {execFileSync}=require('node:child_process')
const fs=require('node:fs')
const git=(...args)=>execFileSync('git',args,{maxBuffer:50*1024*1024})
const patterns=[
  ['github-token',/\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{35,})\b/],
  ['aws-access-key',/\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/],
  ['private-key',/-----BEGIN (?:[A-Z0-9]+ )?PRIVATE KEY-----/],
  ['jwt',/\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{20,}\b/],
  ['credential-url',/[a-z][a-z0-9+.-]*:\/\/[^\s/:@]+:[^\s/@]+@[^\s/]+/i],
  ['literal-config-secret',/^\s*(?:JWT_SECRET|DB_PASSWORD|API_KEY|ACCESS_TOKEN)\s*=\s*['"]?(?!REPLACE_|YOUR_|<|\$|\s|$)[^\s'"]+/i]
]
let inspected=0, binaries=0, findings=0
function scan(label,buffer){
  if(buffer.includes(0)){binaries++;return}
  inspected++
  buffer.toString('utf8').split(/\r?\n/).forEach((line,i)=>{
    for(const [kind,pattern] of patterns)if(pattern.test(line)){
      console.log(label+':'+(i+1)+' '+kind);findings++
    }
  })
}
const paths=new Set(git('ls-files','--cached','--others','--exclude-standard','-z').toString().split('\0').filter(Boolean))
for(const path of paths)if(fs.existsSync(path)&&fs.statSync(path).isFile())scan('working:'+path,fs.readFileSync(path))
const seen=new Set()
for(const commit of git('rev-list','--all').toString().trim().split('\n').filter(Boolean)){
  for(const entry of git('ls-tree','-r','-z',commit).toString().split('\0').filter(Boolean)){
    const match=entry.match(/^\d+ blob ([a-f0-9]+)\t([\s\S]+)$/)
    if(!match||seen.has(match[1]))continue
    seen.add(match[1]);scan('history:'+commit.slice(0,7)+':'+match[2],git('cat-file','blob',match[1]))
  }
}
console.log(JSON.stringify({textFilesAndBlobs:inspected,binaryFilesAndBlobsSkipped:binaries,findings}))
if(findings)process.exitCode=1
