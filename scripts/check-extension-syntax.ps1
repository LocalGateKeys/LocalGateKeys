Get-ChildItem browser-extension -Filter *.js -File | ForEach-Object {
    node --check $_.FullName
    if ($LASTEXITCODE -ne 0) { throw "Syntax error in $($_.Name)" }
}
