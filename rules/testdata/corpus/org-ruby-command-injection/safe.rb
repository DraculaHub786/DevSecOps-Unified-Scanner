def ping(params)
  IO.popen(["ping", "-c", "1", params[:host]]).read
end
