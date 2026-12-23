package ops
import "os/exec"
func Archive(dir string) error {
	return exec.Command("tar", "czf", "/tmp/out.tgz", dir).Run()
}
