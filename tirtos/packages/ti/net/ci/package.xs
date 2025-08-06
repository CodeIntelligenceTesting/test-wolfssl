/*
 *  ======== package.xs ========
 */

/*
 *  ======== getLibs ========
 *  Contribute cI library.
 */
function getLibs(prog) 
{
    return ("lib/ci.a" + prog.build.target.suffix);
}
