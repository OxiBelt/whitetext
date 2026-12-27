-- The form handler of httpd for the form scenarios (tests/e2e/forms.py and
-- crates/whitetext-e2e/src/forms.rs): mod_lua reads the form in the
-- request, and the answer has a `name=value` line for each field, sorted
-- by name.
function handle(r)
    r.content_type = "text/plain"
    local _, form = r:parsebody(1048576)
    local names = {}
    for name in pairs(form or {}) do
        names[#names + 1] = name
    end
    table.sort(names)
    for _, name in ipairs(names) do
        for _, value in ipairs(form[name]) do
            r:write(name .. "=" .. value .. "\n")
        end
    end
    return apache2.OK
end
